#!/usr/bin/env python3
"""Regenerate every artifact derived from the rules, in the one correct order.

Adding one rule used to fail nineteen tests, each naming a symptom and none
naming a command: the fixture was stale, the playbook did not exist, the
ceiling entry was missing, the matrix counted 39, the navigator layer was
stale. Recovering from that meant reading eight generator scripts to work out
which four had to run before which others - `build_bundle.py` before
`build_savedsearches.py`, `convert_check.py` before `generate_matrix.py`,
because the matrix publishes the conversion stamp.

This tool is that knowledge in one place. `--check` runs each step and reports
whether the tree is already current without writing anything; the default
writes. Both call the same scripts in the same order, so a passing `--check`
is a claim that running the default would change nothing - and that claim is
tested.

What it deliberately does not do: touch `fixtures/`. A fixture derived from
its own rule proves only that the rule is self-consistent (G-09), and running
`generate_fixtures.py` unconditionally would overwrite a captured fixture with
a designed one. That step is offered and skipped by default, with `--fixtures`
to opt in.

Usage:
    python3 tools/refresh.py            # regenerate everything
    python3 tools/refresh.py --check    # verify; exit 1 if anything is stale
"""
import argparse
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# (label, argv, artifacts it owns). Ordered exactly as ci/gate.sh runs them:
# convert_check writes the stamp generate_matrix publishes, and build_bundle
# writes the manifest build_savedsearches reads.
STEPS = [
    ("conversion", ["ci/convert_check.py", "--backends", "splunk", "elastic", "kusto",
                    "--quiet"], ["attack/conversion.json"]),
    ("fixtures", ["tools/generate_fixtures.py"], ["fixtures/"]),
    ("navigator layer", ["tools/export_navigator.py"], ["attack/navigator-layer.json"]),
    ("matrix", ["tools/generate_matrix.py"], ["attack/matrix.md"]),
    ("playbooks", ["tools/generate_playbooks.py"], ["response/rules/"]),
    ("SACL script", ["tools/build_sacl_script.py"], ["deploy/telemetry/set-sacls.ps1"]),
    ("yara corpus", ["tools/build_yara_corpus.py"], ["yara/corpus/"]),
    ("joins", ["deploy/build_joins.py"], ["deploy/joins/"]),
    ("splunk bundle", ["deploy/build_bundle.py", "--backend", "splunk",
                       "--out", "dist/splunk-queries.spl",
                       "--manifest", "dist/splunk-manifest.json"],
     ["dist/splunk-queries.spl"]),
    ("saved searches", ["deploy/build_savedsearches.py"], ["dist/savedsearches.conf"]),
]

# Generators whose `--check` mode compares rather than writes. The others are
# idempotent writers (they produce identical bytes from identical input), which
# is why this tool can check them by comparing the tree before and after.
CHECKABLE = {"ci/convert_check.py", "tools/generate_fixtures.py",
             "tools/generate_playbooks.py", "tools/build_sacl_script.py",
             "deploy/build_joins.py", "tools/build_yara_corpus.py"}


def run(argv, dry_run):
    call = [sys.executable, *argv]
    if dry_run:
        script = ROOT / argv[0]
        text = script.read_text(encoding="utf-8")
        if '"--check"' in text or "'--check'" in text:
            call = [sys.executable, argv[0], "--check"]
    return subprocess.run(call, cwd=ROOT, capture_output=True, text=True)


def snapshot():
    """{path: bytes} for every tracked file a generator could change.

    Read from git rather than the filesystem so untracked output (dist/, which
    is ignored) does not count as a change, which makes `--check` honest about
    what would land in a commit.
    """
    out = {}
    ls = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True)
    for rel in ls.stdout.decode("utf-8").split("\0"):
        if not rel:
            continue
        path = ROOT / rel
        if path.is_file():
            out[rel] = path.read_bytes()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true",
                    help="report staleness without writing")
    ap.add_argument("--fixtures", action="store_true",
                    help="also regenerate fixtures (overwrites captured ones)")
    args = ap.parse_args()

    steps = [s for s in STEPS if args.fixtures or s[0] != "fixtures"]
    if not args.fixtures:
        print("skipping fixtures: a derived fixture proves only self-consistency "
              "(see docs/gap-register.md G-09); pass --fixtures to regenerate")

    before = snapshot() if args.check else {}
    stale = []
    for label, argv, artifacts in steps:
        if args.check and argv[0] in CHECKABLE:
            r = run(argv, dry_run=True)
            if r.returncode != 0:
                stale.append((label, artifacts, r.stdout + r.stderr))
            continue
        r = run(argv, dry_run=False)
        if r.returncode != 0:
            print(f"FAIL {label}: {r.stderr.strip() or r.stdout.strip()}")
            return r.returncode
        if not args.check:
            print(f"ok   {label}")

    if not args.check:
        return 0

    after = snapshot()
    # Some generators (generate_matrix.py, export_navigator.py) have no --check
    # mode and write unconditionally. Comparing before/after detects that, but
    # a check must also leave the tree as it found it - otherwise `refresh.py
    # --check` silently performs the repair it was asked to report. Restore any
    # file the run changed, so "check" cannot be a write in disguise.
    changed = sorted(rel for rel in set(before) | set(after)
                     if before.get(rel) != after.get(rel))
    for rel in changed:                       # restore first...
        path = ROOT / rel
        if rel in before:
            path.write_bytes(before[rel])
        elif path.is_file():
            path.unlink()
    if changed:                               # ...then report what was restored
        stale.append(("generated file is stale or was overwritten",
                      changed, ""))
    if stale:
        print("\nstale - run python3 tools/refresh.py to fix:")
        for label, artifacts, detail in stale:
            print(f"  {label}: {', '.join(artifacts) if isinstance(artifacts, list) else artifacts}")
            for line in (detail or "").strip().splitlines()[:4]:
                print(f"    {line}")
        return 1
    print("\nrefresh: every generated artifact is current")
    print("\nNot derivable, and still yours to write by hand:")
    for line in (
        "  metrics/ceilings.json        a volume ceiling is a judgement; the "
        "generated entry would be a guess",
        "  docs/*.md rule totals        the assessment and deployment docs state "
        "counts a test recomputes from the tree",
        "  docs/technique-lab-guide.md  a technique with no section has no "
        "capture procedure",
        "  fixtures/                    a fixture derived from its own rule "
        "proves self-consistency only (G-09)",
        "  CHANGELOG.md                 every commit needs a line; "
        "tools/release.py --check-changelog says which",
    ):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
