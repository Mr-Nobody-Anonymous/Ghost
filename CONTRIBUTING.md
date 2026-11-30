# Contributing

## Requirements

- Python **3.10 or newer**. The floor is set by pySigma 1.5.1, not by this
  repository's own code. `ci/check_env.py` enforces it, CI runs 3.10 and 3.11,
  and `tests/test_scope.py` rejects both syntax *and* standard-library names
  newer than the floor - a grammar check alone let `datetime.UTC` (3.11+) reach
  three files and fail the gate on 3.10 alone.
- `pip install -r requirements.txt` — the versions are pinned because the gate
  compares generated query text against results produced with exactly those
  versions. A backend upgrade is a deliberate commit, not a side effect.


Thanks for helping improve the detection content.

## What belongs here

- Sigma rules (`sigma/`), YARA rules (`yara/`)
- Telemetry definitions and collector configuration (`telemetry/`, `pipeline/`)
- Inert fixtures and test harnesses (`fixtures/`, `tests/`, `ci/`)
- Documentation that makes detections reviewable (`docs/`, `response/`, `metrics/`)

## What does not belong here

- Implant source, build recipes, or compiled payloads
- Exploit code, evasion implementations, or working C2
- Real credentials, real user data, or captures from systems you do not own
- Anything that executes against a third party

Contributions containing offensive implementations will be declined. This is
a defensive repository by design.

## Before opening a pull request

1. Read `sigma/_schema.md`. Every rule needs `level`, `falsepositives`,
   `references`, `dedup_key`, pinned ATT&CK technique tags, and a separate
   `tactics` list.
2. Regenerate everything the rule touches, then run the checks:

```bash
python3 tools/refresh.py              # matrix, navigator, playbooks, joins,
                                      # SACL script, conversion stamp
python3 tools/refresh.py --check      # prove the tree is current; writes nothing
python3 detection-as-code/validate_rules.py
python3 -m unittest discover -s tests -p 'test_*.py'
```

   `refresh.py` covers every artifact derived from the rules. It stops at the
   ones that need a judgement - a volume ceiling, a documented rule total, a
   lab-guide section, a captured fixture - and it prints that list when the
   check passes, so "all done" is never a guess.

3. Add or update a fixture under `fixtures/per_rule/` and a negative case under
   `fixtures/negative/`. Fixtures must be authored from captured events, not
   copied from the rule. If you cannot capture yet, mark status `designed`.
4. Add a triage step in `response/rules/<id>.md` and a volume ceiling entry in
   `metrics/ceilings.json`.
5. If you change `telemetry/sysmon-config.xml` or `telemetry/auditpol.md`,
   regenerate `baseline/manifest.json` and explain why in the PR.

## Commit hygiene

- Keep commits focused; one rule per commit where practical.
- Never commit generated packages (`dist/`), bytecode, or traffic logs.
- Use the repository LICENSE for all contributions.

## Local hooks

Install them once per clone:

```bash
git config core.hooksPath .githooks
```

`pre-commit` runs ruff, the test suite and the fixture-freshness check on any
commit that touches code, rules or fixtures. `commit-msg` rejects a subject like
`fix` or `wip`. Both are bypassable with `--no-verify`; CI runs the full gate
regardless, so a bypass cannot get anything merged.

## Changelog

Every commit needs a line in `CHANGELOG.md`, or a `Release-Note:` trailer in the
commit body:

```
Add the campaign layer

Release-Note: a 3-of-4 cross-source campaign rule and its evaluator
```

`python3 tools/release.py --check-changelog` fails on any commit since the last
tag that neither form covers. This is gate stage 12, not a convention.
