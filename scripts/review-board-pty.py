#!/usr/bin/env python3
"""Local board regression. Exercises the packaged command on macOS."""
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time


def setup_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def exercise(binary, example, root, interrupt):
    home = dict(HOME=str(root), PATH=os.defpath, TMPDIR=str(root), TERM='xterm-256color',
                LANG='en_US.UTF-8', KUZUSHI_DISABLE_OPERATOR_PERSISTENCE='1', NO_COLOR='1')
    master, slave = pty.openpty()
    sizes = []

    def resize(width, height):
        sizes.append([width, height])
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', height, width, 0, 0))

    resize(120, 36)
    original = termios.tcgetattr(master)
    args = ['/usr/bin/sandbox-exec', '-p', '(version 1)(allow default)(deny network*)(deny process-fork)',
            binary, 'review', 'board', example]
    child = subprocess.Popen(args, cwd=root, preexec_fn=setup_terminal, env=home,
                             stdin=slave, stdout=slave, stderr=slave)
    output = bytearray()

    def pump(key=b'', seconds=0.25):
        if key:
            os.write(master, key)
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.03)[0]:
                data = os.read(master, 65536)
                if b'\x1b[6n' in data:
                    os.write(master, b'\x1b[1;1R')
                output.extend(data)
                if len(output) > 2000000:
                    raise RuntimeError('excessive output')
            elif child.poll() is not None:
                break

    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and child.poll() is None and b'Review board' not in output:
            pump()
        if b'Review board' not in output:
            raise RuntimeError(f'board did not start: {bytes(output[-110:])!r}')
        if not interrupt:
            for width, height in [(35, 9), (40, 12), (60, 20), (80, 24), (96, 89), (160, 48)]:
                resize(width, height)
                pump()
            for keys in [b'2', b'3', b'4', b'5', b'o', b'c', b'x', b'r', b'?', b'1', b'\x1b[200~q\x1b[201~']:
                pump(keys)
            if child.poll() is not None or b"small" not in output:
                raise RuntimeError('unexpected exit on paste or resize response missing')
            pump(b'q')
        else:
            child.send_signal(interrupt)
            pump()
        code = child.wait(timeout=6)
        if (code != (1 if interrupt else 0) or termios.tcgetattr(master) != original
                or b'\x1b[?1049l' not in output or b'\x1b[?2004l' not in output):
            raise RuntimeError(f'bad exit or incomplete restoration: {code}')
        return dict(signal=interrupt, exit=code, restored=True, sizes=sizes, pasteChecked=not interrupt)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        os.close(master)
        os.close(slave)


if __name__ == '__main__':
    binary = Path(sys.argv[1]).resolve(strict=True)
    sample = Path(__file__).resolve().parents[1] / 'docs/examples/review-board.json'
    for sig in (None, signal.SIGINT, signal.SIGTERM):
        with tempfile.TemporaryDirectory(prefix='review-board-') as name:
            print(json.dumps(exercise(binary, sample, Path(name), sig)), flush=True)
