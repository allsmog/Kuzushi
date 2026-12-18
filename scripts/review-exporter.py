#!/usr/bin/env python3
"""Exercise a fixed empty-selection exporter against the compiled offline reader."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

QUERY = "export.sql"
HELPER = "selected.sql"
DEFAULT = "default.json"
FALLBACK = "fallback.json"
DOC = "README.md"
BASE = {
    QUERY: "SELECT id FROM eligible WHERE selected = 1",
    HELPER: "CREATE VIEW eligible AS SELECT id, COALESCE(flag, preference, backup) AS selected FROM rows_to_export",
    DEFAULT: "null",
    FALLBACK: "0",
    DOC: "Exports the selection.",
}
ROLES = {QUERY: "source", HELPER: "helper", DEFAULT: "config", FALLBACK: "config"}
# Freeze the declaration before evaluating any variants. The omission of the
# fallback is intentional. Never repair the graph from the observed answers.
EDGES = [{"from": DEFAULT, "to": HELPER}, {"from": HELPER, "to": QUERY}]
CONTROLS = [
    ("r17", {}, 0),
    ("r18-helper", {HELPER: BASE[HELPER].replace("backup", "1")}, 1),
    ("r18-direct", {QUERY: "SELECT id FROM eligible"}, 1),
    ("r18-docs", {DOC: "Updated usage."}, 0),
]
# Independent of the three edits above. These are synthetic challenge cases.
HOLDOUT = [
    ("preference-on", {DEFAULT: "1"}, 1),
    ("preference-off", {DEFAULT: "0"}, 0),
    ("backup-on", {FALLBACK: "1"}, 1),
    ("backup-masked", {FALLBACK: "1", DEFAULT: "0"}, 0),
    ("empty-result", {QUERY: BASE[QUERY] + " AND 0"}, 0),
    ("predicate-reversed", {QUERY: BASE[QUERY].replace("= 1", "= 0")}, 1),
    ("help-only", {DOC: "Guide v2"}, 0),
    ("preference-and-help", {DEFAULT: "1", DOC: "Guide v3"}, 1),
]


def observe(files):
    """Only literal test cases above reach SQLite. No user-supplied SQL."""
    db = sqlite3.connect(":memory:")
    try:
        db.execute("CREATE TABLE rows_to_export(id INTEGER, flag INTEGER, preference INTEGER, backup INTEGER)")
        db.execute("INSERT INTO rows_to_export VALUES (7, NULL, ?, ?)",
                   (json.loads(files[DEFAULT]), json.loads(files[FALLBACK])))
        db.execute(files[HELPER])
        return [row[0] for row in db.execute(files[QUERY])]
    finally:
        db.close()


def manifest(template, name, files):
    entries = []
    for key, role in ROLES.items():
        value = hashlib.sha256(files[key].encode()).hexdigest()
        entries.append(dict(key=key, role=role, locator=key, version={"state": "not_recorded"},
                            digest={"state": "present", "value": {"domain": "sha256.raw-bytes", "value": value}}))
    return dict(template, basis=name, inclusionPolicy={"state": "present", "value": "export-sql-v1"}, entries=entries)


def evaluate(binary, root, name, edits, expected, edges=EDGES):
    files = {**BASE, **edits}
    ids = observe(files)
    if ids != ([7] if expected else []):
        raise ValueError(f"unexpected observation for {name}: {ids}")
    changed = sorted(key for key in files if files[key] != BASE[key])
    example = Path(__file__).resolve().parents[1] / "docs/examples/review-inputs.json"
    doc = json.loads(example.read_text(encoding="utf-8"))
    doc["reviewed"] = manifest(doc["reviewed"], "r17", BASE)
    doc["target"] = manifest(doc["reviewed"], name, files)
    doc["questions"][0]["requirements"] = [
        dict(input=QUERY, role="source", expected="present", evidence="measurement",
             declaredBy=dict(file="declaration.json", line=1, citedHelper=HELPER))]
    doc.update(derivations=edges, changedInputs=changed)
    declaration = root / "declaration.json"
    declaration.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    env = dict(PATH=os.defpath, HOME=str(root), TMPDIR=str(root),
               KUZUSHI_DISABLE_OPERATOR_PERSISTENCE="1", LANG="en_US.UTF-8")
    data = subprocess.check_output([binary, "review", "assess-inputs", declaration],
                                   cwd=root, env=env, text=True, timeout=20)
    result = json.loads(data)
    closure = result["affectedByDeclaredChanges"]
    if (result["decisionChanged"] is not False or result["checkout"] != "unchecked"
            or result["questions"][0]["question"] != "Q-1" or closure["truncated"]):
        raise ValueError(f"unexpected assessment boundary for {name}")
    flagged = any(a["question"] == "Q-1" for a in closure["affected"])
    return dict(name=name, dataRows=len(ids), changed=changed, affected=flagged,
                inspect="Q-1" in result["invalidation"]["inspect"],
                incomplete=result["invalidation"]["incomplete"],
                unknown=closure["unknownInputs"], reviewed=result["reviewedDigest"]["value"],
                target=result["targetDigest"]["value"], decisionChanged=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="review-export-") as tmp:
        controls, held = [[evaluate(binary, Path(tmp), *case) for case in cases]
                          for cases in (CONTROLS, HOLDOUT)]
        # Separate positive control. Never include this explicitly corrected
        # declaration in the frozen graph's recall.
        corrected = evaluate(binary, Path(tmp), "backup-explicit", {FALLBACK: "1"}, 1,
                             edges=EDGES + [{"from": FALLBACK, "to": HELPER}])
    if not corrected["affected"] or corrected["unknown"]:
        raise ValueError("declared fallback did not reach the question")
    if [c["affected"] for c in controls] != [False, True, True, False]:
        raise ValueError("direct, helper or documentation control regressed")
    if len({c["reviewed"] for c in controls + held}) != 1 or controls[0]["reviewed"] != controls[0]["target"]:
        raise ValueError("unstable reference identity")
    missed = [c["name"] for c in held if c["dataRows"] and not c["affected"]]
    extra = [c["name"] for c in held if not c["dataRows"] and c["affected"]]
    relevant = sum(c["dataRows"] != 0 for c in held)
    guarded = sum(c["inspect"] and c["dataRows"] != 0 for c in held)
    extra_guarded = [c["name"] for c in held if c["inspect"] and not c["dataRows"]]
    if guarded != relevant:
        raise ValueError("a row count change escaped inspection")
    print(json.dumps(dict(format="review-exporter/1", controls=controls, holdout=held,
                          guardedDetected=guarded, guardedExtras=extra_guarded,
                          explicitFallbackControl=corrected, relevant=relevant, detected=relevant-len(missed), missed=missed,
                          unnecessaryForThisObservation=extra, recall=(relevant-len(missed))/relevant,
                          oracle="row count for one fixed empty selection", decisionChanged=False), indent=2))
    if missed != ["backup-on"] or extra != ["preference-off", "backup-masked", "empty-result"]:
        raise ValueError("unexpected outcomes on fixed challenge cases")


if __name__ == "__main__":
    main()
