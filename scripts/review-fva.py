#!/usr/bin/env python3
"""Test the two local CLI builds using only the bundled queue projects."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def run(binary, fva, root):
    node = shutil.which('node')
    if not node:
        raise RuntimeError('Node required')
    env = dict(PATH=os.defpath, HOME=str(root), TMPDIR=str(root), KUZUSHI_DISABLE_OPERATOR_PERSISTENCE='1')
    base = fva / 'examples/queue/base'
    current = root / 'current'
    request = root / 'request.json'
    response = root / 'response.json'
    comparison = root / 'compare.json'
    responder = [node, fva / 'formal/scripts/respond-review.mjs', request, base, current]
    inspect = [binary, 'review', 'assess-fva', request, response, '--current', comparison]

    def invoke(argv, dest=None, codes=(0,)):
        p = subprocess.run(argv, cwd=root, env=env, timeout=25, capture_output=True)
        if p.returncode not in codes:
            raise RuntimeError(f'{Path(argv[0]).name}: exit {p.returncode}, {p.stderr[:300]!r}')
        if dest:
            dest.write_bytes(p.stdout)
        return json.loads(p.stdout) if p.returncode == 0 or dest else None

    def select(version):
        for file in (fva / 'examples/queue' / version).iterdir():
            if file.is_file():
                shutil.copyfile(file, current / file.name)
        invoke([node, fva / 'bin/fva.mjs', 'compare', base, '--against', current, '--json'],
               comparison, (0, 2))

    def ask():
        invoke([binary, 'review', 'request-fva', comparison, '--question', 'Q-1'], request)
        invoke(responder, response)
        return invoke(inspect)

    current.mkdir()
    select('base')
    original = ask()
    select('edited')
    stale = invoke(inspect)
    invoke(responder, codes=(2,))
    fresh = ask()
    # The response must stay tied to the original request, including exact bytes.
    request.write_bytes(request.read_bytes() + b' ')
    invoke(inspect, codes=(1, 2))
    if not (original['externalClaim']['result'] == 'established'
            and stale['alignment'] == 'stale' and stale['next'] == 'request_again'
            and fresh['alignment'] == 'matches_supplied_comparison'
            and fresh['externalClaim']['result'] == 'refuted'
            and fresh['externalClaim']['trace']['final'] == 6):
        raise RuntimeError('model transition failed')
    for record in [original, stale, fresh]:
        if (record['decisionChanged'] or record['filingEligible'] or record['replayed']
                or record['implementation'] != 'unassessed' or record['origin'] != 'unverified'):
            raise RuntimeError('unjustified promotion')
    return dict(original=original, changed=stale, checkedAgain=fresh,
                refusedStaleRequest=True, refusedEditedRequest=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('fva', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='review-exchange-') as root:
        print(json.dumps(run(args.binary.resolve(strict=True), args.fva.resolve(strict=True), Path(root)), indent=2))
