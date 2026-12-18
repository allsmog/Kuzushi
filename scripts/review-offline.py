#!/usr/bin/env python3
"""macOS offline checks. Only creates synthetic data in a private temporary tree."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def inventory(root):
    entries = []
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise ValueError('Unexpected link in fixture')
        if path.is_file():
            st = path.stat()
            entries.append(dict(path=path.relative_to(root).as_posix(), size=st.st_size,
                                sha256=digest(path), mode=st.st_mode))
    return entries


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def exercise(root, binary, fixture):
    local = root / 'local'
    local.mkdir()
    env = dict(PATH='/usr/bin:/bin', HOME=str(local), TMPDIR=str(local),
               KUZUSHI_DISABLE_OPERATOR_PERSISTENCE='1', LANG='en_US.UTF-8')
    ref = subprocess.check_output([fixture, root], cwd=root, env=env, text=True, timeout=30).strip()
    work = root / 'recorded'
    # Additional unindexed material must survive a complete physical copy.
    (work / 'auxiliary.txt').write_bytes(b'keep on restore\n')
    before = inventory(work)
    clone = root / 'restored'
    shutil.copytree(work, clone, symlinks=True)
    require(inventory(clone) == before, 'restore changed file bytes, names or modes')
    profile = '(version 1)(allow default)(deny network*)(deny process-fork)' \
              '(deny file-write* (subpath (param "ORIGINAL")) (subpath (param "RESTORED")))'
    results = []

    def invoke(*args, expected=0):
        cmd = ['/usr/bin/time', '-l', '/usr/bin/sandbox-exec',
               '-D', 'ORIGINAL=' + str(work), '-D', 'RESTORED=' + str(clone),
               '-p', profile, binary, 'review', *args]
        start = time.perf_counter_ns()
        p = subprocess.run(cmd, cwd=root, env=env, text=True, capture_output=True, timeout=40)
        elapsed = (time.perf_counter_ns() - start) / 1e6
        require(p.returncode == expected, str(args[0]) + ' failed ' + p.stderr[:300])
        peak = re.search(r'(\d+)\s+maximum resident set size', p.stderr)
        require(peak is not None, 'No macOS RSS observation')
        results.append(dict(command=args[0], elapsedMs=round(elapsed, 2),
                            peakBytes=int(peak[1]), exit=p.returncode))
        return p.stdout

    observed = []
    for directory in (work, clone):
        for extra in ([], ['--snapshot', 'r18'], ['--check-checkout']):
            case = json.loads(invoke('explain', ref, '--target', directory, '--json', *extra))
            observed.append({k: case[k] for k in ('assessment', 'legacy', 'decision', 'target')})
    require(observed[:3] == observed[3:], 'restored observations differ')
    preview = invoke('handoff', ref, '--target', clone, '--preview')
    sha = preview.splitlines()[-1].split()[-1]
    require(re.fullmatch('[a-f0-9]{64}', sha), 'expected SHA-256')
    require('O-17 recorded zero data rows' not in preview and str(root) not in preview, 'unexpected disclosure')
    package = root / 'review'
    invoke('handoff', ref, '--target', clone, '--out', package, '--accept-digest', sha)
    invoke('verify-bundle', package, '--expected-digest', sha)
    manifest = json.loads((package / 'manifest.json').read_bytes())
    case_id = manifest['caseCore']['digest']
    response = dict(format='kuzushi.review-response/1', manifestSha256=sha,
                    caseSha256=case_id, actor='second', position='disagree', reasons=['scope'])
    path = root / 'response.json'
    path.write_text(json.dumps(response))
    params = ['preview-response', package, path, '--expected-digest', sha]
    result = json.loads(invoke(*params))
    require(result['previewOnly'] and not result['decisionChanged'] and
            result['actorTrust'] == 'unverified', 'response preview promoted')
    response['caseSha256'] = '0' * 64
    path.write_text(json.dumps(response))
    invoke(*params, expected=1)
    require(inventory(clone) == before and inventory(work) == before, 'review wrote to workspace')
    return dict(platform=platform.platform(), binarySha256=digest(binary), fixtureSha256=digest(fixture),
                observations=results, sourceAndRestoredUnchanged=True, caseSha256=case_id,
                network='denied', childProcesses='denied', files=before,
                retention=dict(dryRun=True, deletable=[], retainedBytes=sum(row['size'] for row in before),
                               reason='Dependencies may be incomplete. Keep the entire recorded workspace.'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('fixture', type=Path)
    args = parser.parse_args()
    if sys.platform != 'darwin':
        parser.error('requires macOS sandbox-exec and time -l')
    with tempfile.TemporaryDirectory(prefix='review-offline-') as temp:
        print(json.dumps(exercise(Path(temp).resolve(), args.binary.resolve(), args.fixture.resolve()), indent=2))
