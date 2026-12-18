#!/usr/bin/env python3
"""Rehearse the alpha.15 reader and writer and current annotation preview on disposable copies only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile


def inventory(root, durable=False):
    result = {}
    for p in sorted(root.rglob('*')):
        if p.is_symlink():
            raise ValueError('unexpected symlink in test workspace')
        if p.is_file() and (not durable or set(p.parts).intersection(('log', 'objects'))):
            result[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return result


def writer_rehearsal(mode, root, snapshot, expected, invoke, previous, current):
    """Replay a real alpha.15 write against disposable synthetic data only."""
    db = root / '.kuzushi/v3/index.sqlite3'
    journal = db.parent / 'log/events-000000.jsonl'
    if mode == 'missing':
        for part in ('log', 'objects'):
            shutil.copytree(snapshot / '.kuzushi/v3' / part, db.parent / part)
    else:
        shutil.copytree(snapshot, root)
    prefix = journal.read_bytes()
    events = [json.loads(line) for line in prefix.splitlines()]
    if ([e['eventKind'] for e in events] != ['finding-observed', 'diagnostic-recorded']
            or events[1]['eventHash'] != expected['eventHash'] or expected['sequence'] != 2):
        raise RuntimeError('expected exactly the two synthetic events')
    if mode == 'behind':
        # Simulate a crash just after event 2 was appended. Rewind only
        # the projection on this private copy. Never change the hash chain.
        with sqlite3.connect(db.as_uri() + '?mode=rw', uri=True) as conn:
            for table in ('audit_events', 'finding_events'):
                cur = conn.execute(f'DELETE FROM {table} WHERE seq=2 AND event_hash=?',
                                   (expected['eventHash'],))
                if cur.rowcount != 1:
                    raise RuntimeError('unexpected synthetic projection')
            if conn.execute("UPDATE meta SET value='1' WHERE key='applied_seq' AND value='2'").rowcount != 1:
                raise RuntimeError('unexpected synthetic cursor')
        conn.close()
    original = inventory(root, True)
    for n in (1, 2):
        seed = root.parent / f'{mode}-{n}.jsonl'
        seed.write_text(json.dumps(dict(file='src/demo.rs', line=n, severity='low',
                                        title=f'Compatibility control {n}')) + '\n')
        result = json.loads(invoke(previous, 'run', 'workspace:import-findings', '--target', root,
                                   '--option', 'path=' + str(seed)))
        if not result['ok'] or result['data']['imported'] != 1:
            raise RuntimeError('prior writer did not import the control')
        stream = journal.read_bytes()
        if not stream.startswith(prefix) or len(stream) <= len(prefix):
            raise RuntimeError('prior writer did not preserve and extend the log')
        prefix = stream
        after = inventory(root, True)
        if any(after.get(k) != v for k, v in original.items() if '/objects/' in k):
            raise RuntimeError('prior writer changed an attachment')
        check = root.parent / f'{mode}-audit-{n}'
        check.mkdir()
        for item in db.parent.glob('index.sqlite3*'):
            shutil.copy2(item, check / item.name)
        with sqlite3.connect((check / db.name).as_uri() + '?mode=rw', uri=True) as conn:
            records = conn.execute("select event_hash, seq from audit_events where subject='review-annotation-v1'").fetchall()
            cursor = int(conn.execute("select value from meta where key='applied_seq'").fetchone()[0])
            decisions = conn.execute("select count(*) from review_decisions").fetchone()[0]
        conn.close()
        if records != [(expected['eventHash'], 2)] or cursor != len(stream.splitlines()) or decisions:
            raise RuntimeError('recovered projection differs from the original history')
        before = inventory(root)
        listing = json.loads(invoke(current, 'review', 'annotations', '--target', root, readonly=True))
        if (listing['rows'] != [expected] or listing['truncated'] or listing['decisionChanged']
                or before != inventory(root)):
            raise RuntimeError('reopened note or workspace changed')
    return dict(initialIndex=mode, writerOpens=2, verifiedNotes=1, cursor=cursor,
                logPrefixPreserved=True, attachmentPreserved=True, decisions=0)


def rehearse(fixture, previous, current, temp):
    work = temp / 'workspace'
    shutil.copytree(fixture, work, symlinks=True)
    ledger = inventory(work, True)
    if not ledger or not any('objects/' in p for p in ledger):
        raise RuntimeError('need the synthetic annotation fixture including an attachment')
    env = dict(PATH=os.defpath, HOME=str(temp), TMPDIR=str(temp), KUZUSHI_DISABLE_OPERATOR_PERSISTENCE='1')
    profile = '(version 1)(allow default)(deny network*)'

    def invoke(bin_path, *cmd, readonly=False):
        sandbox = profile + ('(deny process-fork)(deny file-write* (subpath (param "WORK")))' if readonly else '')
        return subprocess.check_output(['/usr/bin/sandbox-exec', '-D', 'WORK=' + str(work),
                                        '-p', sandbox, bin_path, *cmd], cwd=temp, env=env, timeout=30,
                                       stderr=subprocess.PIPE)

    version = invoke(previous, '--version').decode().strip()
    if 'alpha.15' not in version:
        raise RuntimeError('wrong prior build')
    history = json.loads(invoke(previous, 'findings', '--target', work, '--json'))
    if ledger != inventory(work, True):
        raise RuntimeError('prior release changed the log or objects')
    snapshot = temp / 'snapshot'
    shutil.copytree(work, snapshot)
    before = inventory(snapshot)
    # Restore into a new, empty destination. The input fixture remains untouched.
    work = temp / 'restored'
    shutil.copytree(snapshot, work)
    if before != inventory(work):
        raise RuntimeError('incomplete restored copy')
    listed = json.loads(invoke(current, 'review', 'annotations', '--target', work, readonly=True))
    if len(listed['rows']) != 1 or listed['rows'][0]['integrity'] != 'verified':
        raise RuntimeError('missing or unverified opaque annotation')
    note = listed['rows'][0]['note']
    if note['requestId'] != 'req-restore-01' or note['identityVerified']:
        raise RuntimeError('annotation mismatch')
    draft = temp / 'draft.json'
    draft.write_text(json.dumps(dict(requestId='review-020', kind='question', actor='reviewer-2',
                                     body='Is this still current?', subjectFp='fp3_annotation_subject')))
    plan = json.loads(invoke(current, 'review', 'preview-annotation', draft, '--target', work, readonly=True))
    if plan['saved'] or not plan['pins'] or not plan['previewDigest'] or before != inventory(work):
        raise RuntimeError('unsafe or unbound preview')
    # Compare the full restore with the released findings reader on just
    # the durable records. No production data or live database is edited.
    work = temp / 'ledger-only'
    for section in ('log', 'objects'):
        path = Path('.kuzushi/v3') / section
        shutil.copytree(snapshot / path, work / path)
    if inventory(work, True) != ledger:
        raise RuntimeError('incomplete ledger-only fixture')
    invoke(previous, 'findings', '--target', work, '--json')
    if inventory(work, True) != ledger:
        raise RuntimeError('prior release changed durable inputs during recovery')
    db = work / '.kuzushi/v3/index.sqlite3'
    # The old process has exited. Copy any WAL to a private location to
    # include pending commits without creating sidecars in the workspace.
    private = temp / 'private'
    private.mkdir()
    for item in db.parent.glob('index.sqlite3*'):
        shutil.copy2(item, private / item.name)
    with sqlite3.connect((private / db.name).as_uri() + '?mode=rw', uri=True) as conn:
        rows = conn.execute('select count(*) from audit_events').fetchone()[0]
    sparse = inventory(work)
    if rows == 0:
        try:
            invoke(current, 'review', 'annotations', '--target', work, readonly=True)
        except subprocess.CalledProcessError as failure:
            if (failure.returncode not in (1, 2) or
                    b"Could not capture a current, stable review index" not in failure.stderr):
                raise
        else:
            raise RuntimeError('stale projection appeared complete')
    if sparse != inventory(work):
        raise RuntimeError('current reader modified sparse workspace')
    recoveries = []
    for mode in ('missing', 'behind'):
        work = temp / mode
        recoveries.append(writer_rehearsal(mode, work, snapshot, listed['rows'][0],
                                           invoke, previous, current))
    return dict(previous=version, previousFindingCount=history['count'], previousLogAndObjectsPreserved=True,
                ledgerOnlyAuditRowsAfterOldFindings=rows, staleIndexRefused=True if not rows else None,
                previousWriterRecoveryTested=True, recoveries=recoveries, workspaceRestored=True, verifiedRows=1,
                previewBound=True, previewSaved=False, workspaceUnchanged=True,
                network='denied', currentChildProcesses='denied', previousGitAllowed=True, currentWorkspaceWrites='denied')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('fixture', 'previous', 'current'):
        parser.add_argument(key, type=Path)
    a = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='annotation-restore-') as temp:
        print(json.dumps(rehearse(a.fixture.resolve(), a.previous.resolve(), a.current.resolve(), Path(temp)), indent=2))
