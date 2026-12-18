#!/usr/bin/env python3
"""Interactive macOS regression with a synthetic ledger and fresh home."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import tempfile
import termios
import time

SIZES = [(40, 12), (60, 20), (96, 89), (120, 36), (160, 48), (80, 24)]


def assert_state(ok, message):
    if not ok:
        raise RuntimeError(message)


def terminal_session():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def exercise(root, binary, fixture, interrupt):
    home = root / 'home'
    cfg = home / '.kuzushi/v3'
    cfg.mkdir(parents=True)
    (cfg / 'config.toml').write_text(
        '[[operator.keybindings]]\ncontext="review_rehearsal"\naction="preview"\nbindings=["F5"]\n')
    env = dict(HOME=str(home), PATH='/usr/bin:/bin', TMPDIR=str(root), TERM='xterm-256color',
               LANG='en_US.UTF-8', KUZUSHI_DISABLE_OPERATOR_PERSISTENCE='1', NO_COLOR='1')
    subprocess.run([fixture, root], cwd=root, env=env, check=True, stdout=subprocess.DEVNULL, timeout=30)
    work = root / 'recorded'
    events = work / '.kuzushi/v3/log'
    def ledger():
        return {p.name: p.read_bytes() for p in events.glob('*.jsonl')}
    saved = ledger()
    assert_state(saved, 'No recorded fixture')
    master, slave = pty.openpty()
    def resize(w, h):
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', h, w, 0, 0))
    resize(80, 24)
    before = termios.tcgetattr(master)
    args = ['/usr/bin/sandbox-exec', '-p', '(version 1)(allow default)(deny network*)(deny process-fork)',
            binary, 'shell', '--no-session-persistence', '--target', work]
    child = subprocess.Popen(args, cwd=work, preexec_fn=terminal_session, env=env,
                             stdin=slave, stdout=slave, stderr=slave)
    def frame(keys=b'', wait=0.55):
        if keys:
            os.write(master, keys)
        end = time.monotonic() + wait
        data = bytearray()
        while time.monotonic() < end and len(data) < 2000000:
            if select.select([master], [], [], 0.05)[0]:
                chunk = os.read(master, 65536)
                data.extend(chunk)
                if b'\x1b[6n' in chunk:
                    os.write(master, b'\x1b[1;1R')
            elif child.poll() is not None:
                break
        return bytes(data)
    try:
        initial = bytearray()
        deadline = time.monotonic() + 30
        while b'READY THE MAP RUN' not in initial and b'SETUP' not in initial:
            initial.extend(frame(wait=0.35))
            assert_state(time.monotonic() < deadline and child.poll() is None, 'Shell was not ready')
        frame(wait=0.25)
        for key in (b'\x1b', b'findings\r', b'\x1b', b'\x1b'):
            frame(key)
        panel = frame(b'\x1b[19~')
        assert_state(b'QUEUE' in panel and b'F-0001' in panel, 'Missing recorded queue')
        if interrupt:
            child.send_signal(interrupt)
        else:
            for size in SIZES:
                resize(*size)
                data = frame()
                assert_state(b'F-0001' in data, 'Lost selection at ' + str(size))
            frame(b'\r')
            draft = frame(b'a')
            assert_state(b'F5' in draft and b'EDIT' in draft, 'Remapped preview key missing')
            pasted = frame(b'\x1b[200~test reason\x1b[201~')
            assert_state(b'test reason' in pasted and b'PREVIEW' not in pasted, 'Paste escaped draft')
            assert_state(b'PREVIEW' not in frame(b'\x10'), 'Old shortcut still active')
            assert_state(b'PREVIEW' in frame(b'\x1b[15~'), 'F5 failed to preview')
            assert_state(b'Nothing was saved' in frame(b'\x1b'), 'Missing cancellation notice')
            frame(b'\x1b')
            frame(b'\x1b')
            os.write(master, b'\x03')
        tail = frame(wait=3)
        code = child.wait(timeout=3)
        assert_state(code == (1 if interrupt else 0), 'Unexpected exit ' + str(code))
        assert_state(b'\x1b[?1049l' in tail, 'Did not leave alternate screen')
        assert_state(termios.tcgetattr(master) == before, 'Terminal attributes changed')
        # Session startup may append operator events. It must never append a decision.
        current = ledger()
        assert_state(all(current.get(name, b'').startswith(data) for name, data in saved.items()),
                     'Existing history changed')
        added = [json.loads(line) for name, data in current.items()
                 for line in data[len(saved.get(name, b'')):].splitlines()]
        assert_state(not any('decision' in json.dumps(e).lower() for e in added), 'Unexpected decision write')
        return dict(signal=interrupt, exit=code, restored=True, newEvents=len(added),
                    sizes=[] if interrupt else SIZES, remappedPreview=not interrupt)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        os.close(slave)
        os.close(master)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('fixture', type=Path)
    args = parser.parse_args()
    for sig in (None, signal.SIGINT, signal.SIGTERM):
        with tempfile.TemporaryDirectory(prefix='review-pty-') as tmp:
            print(json.dumps(exercise(Path(tmp).resolve(), args.binary.resolve(), args.fixture.resolve(), sig)),
                  flush=True)
