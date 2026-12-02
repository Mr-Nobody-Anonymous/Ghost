# Gap register

What this repository is missing, ordered by how much it costs. "Closed" means
code enforces it and the gate fails without it. "Open" means no amount of
prose fixes it — it needs a lab machine, a sample, or an hours-long capture.

This file is the answer to "what is this missing". It is generated from a real
audit, not a wishlist: the same list drove the commits dated 2026-11-27.

**Now: 44 gaps - 17 open, 27 closed.** The count is checked against
the rows by `tests/test_gap_register.py`; it is not maintained by hand.

---

## Closed in this pass (the things that made every other claim unreliable)

| # | Gap | Why it was worse than "missing" | Now |
|---|---|---|---|
| 1 | **No rule could reach a backend** | Every rule carried `status: designed`, which pySigma rejects with `SigmaStatusError` *before* conversion. Conversion was never going to work, on any machine. | `status` is the Sigma field; the repo lifecycle moved to `lifecycle:` |
| 2 | **The conversion gate could never pass** | It required `pysigma-backend-kql`, **404 on PyPI**. The gate was red for a reason nobody could fix, which trained everyone to ignore it. | Requires packages that exist; measures each rule's *declared* support and fails on over- and under-claiming: splunk 36/39, elastic 32/39, kusto 32/39 |
| 3 | **Correlations were not Sigma** | `type: frequency` and `type: sequence` are not Sigma 2.1 correlation types. pySigma refused to load the files while the local evaluator "passed" them — two harnesses, neither agreeing with reality. | `event_count` / `temporal`; evaluator implements the real semantics |
| 4 | **The ATT&CK pin validated itself** | It contained `T1533`, which is not a technique in ATT&CK at all, because the "pinned" list had been written from the rules. | Generated from the real STIX bundle by `tools/pin_attack_bundle.py`, hash-recorded, revocations surfaced |
| 5 | **The pin was 6 releases stale** | Pinned to 14.1 while 20.1 was current. v20 **revoked `T1562`** and split Defense Evasion into `Stealth` and `Defense Impairment`, so six rules cited a dead ID and a dead tactic. | Upgraded to **20.1** (706 techniques, 15 tactics). `T1562.001` → `T1685`. Tactic lists are now **derived** from the bundle and a test fails on any pair the bundle does not support |
| 6 | **Negative fixtures proved nothing** | They were produced by mutating the positive event, so they matched the rule for the right reason. | Built from scratch by inverting only what the rule reads; must miss every `filter*` section |
| 7 | **Fixtures held values no host emits** | Registry keys under `C:\Users\...\Software\`, URIs as file paths, `.bmp` as a directory name. | `detection-as-code/fieldtypes.py` field-type model; test-enforced |
| 8 | **Rules that could not fire on the telemetry they claimed** | Sysmon `23` for a delete (it is 26), `TargetImage` = a DLL on Sysmon 10, double-escaped path literals, a URI rule requiring a path *and* a query. | All fixed, with a field-contract check that rejects these shapes by name |
| 9 | **The Sysmon config enabled nothing useful** | Archive path did not exist; the ProcessAccess selection could never match; it claimed EID 24 was off while enabling it. | Rewritten, XML-parsed, hash-pinned in `baseline/manifest.json` |
| 10 | **No deployable artifact** | 39 rules and nothing a SIEM could ingest. | `deploy/build_bundle.py` emits real pySigma query text + manifest, refuses stale conversion results |
| 11 | **Silent skips** | A missing dependency made stages "pass". | 10-stage gate; an absent dependency is a failure |
| 12 | **The staleness check could not fail** | `deploy/build_bundle.py` compared a wall clock, then a stamp derived only from the stored results. Both agreed with themselves. | Stamp is sha256 over the rule files *and* the outcomes; a test edits a rule and asserts the build exits 1 |
| 13 | **Three checks warned instead of failing** | The query lint printed `warn` for a field that does not exist and exited 0; Suricata rules had no check at all; YARA was only compiled, never matched. | Unknown hunt fields fail; `pipeline/lint_suricata.py` parses signatures, SIDs and their ATT&CK metadata; YARA match logic is asserted both ways |
| 14 | **Every rule declared suppression that nothing shipped** | `dedup_key`, `dedup_window` and `min_eval_interval` existed on every rule and were consumed by nothing, so a deploy was 39 queries with no dedup policy. | Suppression travels in the bundle manifest with a Splunk `alert.suppress` string; the arithmetic is validated |
| 15 | **`|re` selections produced unmatchable fixtures** | The generator ignored the modifier and rendered a `C:\` path for a `[D-Z]:` rule. | Pattern expansion *verified with `re.search`*, raising instead of emitting a value the rule cannot match |
| 16 | **`Source: true` in a DNS fixture** | `|exists` returned the constraint literal, not telemetry. | Field-appropriate present values; a test rejects boolean leakage |
| 17 | **An IOC with no detector** | `analysis/iocs.md` named `svc_update.exe`; no rule covered it. | `removable_media_spreader_write.yml` |
| 18 | **Dependencies were unpinned** | CI installed whatever pip resolved while the gate compared generated query text against a fixed result. | `requirements.txt` + a gate stage that fails on drift |
| 19 | **The emulator was never checked against its rules** | Running it proved nothing about whether the beacon rules match its output. | `emulation/verify_emulation.py`, which does fail when they diverge |
| 20 | **The defensive-only claim had no test** | SCOPE.md's central promise was prose; one commit could have made it false. | `tests/test_scope.py` - capability imports, calls, loopback-only, no binaries |
| 21 | **No ATT&CK Navigator layer** | Coverage existed only as a Markdown table. | `tools/export_navigator.py`; scores evidence, not rule count, so it renders at 1 |
| 22 | **No stated or tested Python floor** | `Path.is_relative_to` sets 3.9; nothing said so and CI tested only 3.11. | Floor declared and enforced in `ci/check_env.py`; CI matrixes 3.9 and 3.11; a test parses every file with 3.9 grammar |
| 23 | **The gate rewrote the tree** | Wall clock in `conversion.json` and in the matrix header made `git status` dirty after every run, which hides real changes. | Two consecutive gate runs leave the tree clean |
| 24 | **No Python correctness lint** | 4,500 lines; a lint run found two late-binding closure bugs (B023) in the test helper and a `--verbose` flag that did nothing. | `pyproject.toml` selects correctness rules only (F, B, E9, UP, PERF); gate stage 2 |
| 25 | **No alert-quality feedback loop** | `docs/tuning-log.md` was an empty table with no machine link from an alert to the rule, its ceiling, or its lifecycle. | `tuning/observations.csv` + `tools/tuning_log.py`: `--render` regenerates the doc, `--apply-ceilings` promotes a measured events/day, and `tuned` without a `keep` observation fails the gate |
| 26 | **Five correlations were dead ends on Elastic and Kusto** | `ci/convert_check.py` recorded `unsupported` and the docs said "build the join in the SIEM". A user on Elastic got five `unsupported` lines and a Markdown spec. | `deploy/build_joins.py` emits EQL `sequence`, ES|QL thresholds and Kusto joins from the rules; a gate stage keeps them current |
| 27 | **The stage0 -> stage1 join was documented, not built** | `docs/sequence-rules.md` entry 3 said "not implemented". Two rules deployed and nothing connected them. | `analytics/stage_join.py`: shared-parent join on `ParentProcessGuid`, signature/window/skew checked, one chain and four near-misses in a fixture |
| 28 | **No cross-source campaign rule** | Every correlation proved one ordering inside one source; nothing said "recon then tamper then persist then egress on one host". | `sigma/campaign_implant_sequence.yml` + `analytics/campaign.py`: 3-of-4 chains, with a 2-of-4 host in the fixture that must not fire |
| 29 | **No pre-commit hook** | The gate existed and nothing ran it before a commit; 19 commits landed with no local check. | `.githooks/pre-commit` (ruff + tests + fixture freshness) and `commit-msg`; both proven to reject bad input by `tests/test_hooks.py` |
| 30 | **No release or change discipline** | `CHANGELOG.md` was hand-maintained and stale twice; no tags, no derived version, no artifact identity. | `tools/release.py`: content digest over 196 behaviour files, derived `vYYYY.MM.DD.N`, and `--check-changelog` fails on any commit the changelog does not mention. Found 19 unrecorded commits; all now written up |
| 31 | **The YARA rule had no corpus** | It compiled, which is a syntax check; nothing proved it matched a build or stayed quiet on software. | `yara/corpus/` built by `tools/build_yara_corpus.py`: 1 implant stand-in, 6 benign files each carrying a real indicator, 5 partials. Widening one rule branch to `any of` is caught as a Defender-impersonating false positive |
| 32 | **Overlap with upstream SigmaHQ was unknown** | "Whether any rule duplicates an existing SigmaHQ rule is unknown" - and a re-invented rule inflates the coverage claim. | `tools/sigmahq_overlap.py`: 3,164-rule cached snapshot, family + product + technique + directed-coverage join. Result: **no duplicate, no divergence**; two ancestor-path artefacts recorded as artefacts. Three bugs in the check's own history are regression tests |
| 33 | **No saved-search packaging** | Importing 38 searches with schedules and suppression was manual. | `deploy/build_savedsearches.py` emits `dist/savedsearches.conf`: 33 searches, all disabled, 5m schedule floor, suppression from each rule's own `dedup_key`, unique id-suffix tags |

---

## Open — ordered by cost

### P0. Nothing here has ever seen a real host (the whole point)

| ID | Gap | What closing it costs | Where |
|---|---|---|---|
| G-01 | **No blind capture.** Every one of the 39 fixtures is `designed`: derived from its rule, so it proves consistency, not detection. `docs/technique-lab-guide.md` now supplies the missing half - mechanism, expected event IDs and a safe test for all 18 techniques - but no one has run it. | One lab VM, one Sysmon install, one run of `tools/capture_kit.py` per rule. Hours, not weeks. | `docs/maturity.md` gate 5 |
| G-02 | **No golden clean baseline.** Nobody has shown that the required EventIDs and fields even appear on an idle host, so a rule could be silently unmatched forever. | 24 h of a clean VM with the pinned config. This is the cheapest P0 and it unblocks G-01. | gate 4 |
| G-03 | **No benign corpus run.** Precision is unknown. `tools/benign_corpus.py` now measures it from collected telemetry, and its arithmetic is tested in both directions (a filtered event scores 0, the same event unfiltered scores 1). The measurement works; the corpus does not exist. | One business day per software class in `fixtures/benign/`. | gate 7 |
| G-04 | **No volume measurement.** Every `metrics/ceilings.json` entry says `measured: false`. The ceilings are editorial budgets. | Needs G-02 + G-03. | gate 10 |

### P1. Telemetry the implant needs and Windows does not log

These cannot be fixed with a query. They need a sensor decision.

| ID | Behavior | Why a rule cannot cover it | Cheapest option |
|---|---|---|---|
| G-05 | AMSI / ETW patching | Sysmon 10 targets *processes*; you cannot select a loaded module. ETW patching also blinds the collector. | EDR memory-write telemetry, or Kernel-ETW `Microsoft-Windows-Threat-Intelligence` (requires an ELAM-signed consumer) |
| G-06 | Keylogging (`GetAsyncKeyState` polling) | No native log; only the `kl.enc` staging file is visible. | EDR API telemetry, or a keyboard-class filter driver |
| G-07 | Clipboard capture | Sysmon 24 exists but is a firehose and is off in this config. | Sysmon 24 with a scoped window, or EDR |
| G-09 | Single-instance mutex | Handle telemetry is EDR-only. | EDR, or skip — very low signal |
| G-10 | USB insertion, to pair with `autorun.inf` writes | Sysmon has no device-arrival event here. | Windows `DriverFrameworks-UserMode` 2003/2102, or EDR device control |
| G-11 | Custom HTTP header retention | The C2 rules read `cs-header-X-Id`; most proxies drop unknown headers. **Unproven, not unknown-but-fine.** | Test one request through the actual proxy before trusting 4 of 39 rules |

### P1b. Detectors that exist but are weaker than their description

| ID | Rule | Claim vs reality |
|---|---|---|
| G-23 | `screenshot_bmp_artifact.yml` is untested against a real screen-capture tool | Any `.bmp` under Temp. Cannot inspect contents or confirm screen dimensions from Sysmon 11 - corrected in the description, still a weak signal. |
| G-24 | `removable_media_spreader_write.yml` | Drive-letter test cannot distinguish a USB stick from a second internal disk; Sigma cannot express `DRIVE_REMOVABLE`. Needs a SIEM-side drive-type join, which means a real SIEM and a host with two internal volumes to prove the join actually filters. Neither exists here. |
| G-25 | `autorun_inf_writes.yml` | Windows 10 1703+ ignores AutoRun for USB media, so half the technique is historical. Kept as a spread-artifact signal, not an execution one. |
| G-26 | `ua_anomaly.yml` is a hunt lead, not a detection | A user-agent match is the weakest possible C2 signal: one string a builder can set to anything. It is rated low and labelled as a lead, and that is the decision, not a defect. What is still missing is the run that shows how often it fires on real proxy traffic - the benign corpus and a live proxy, neither of which exists here. |


### P3. Engineering hygiene

| ID | Gap | Detail |
|---|---|---|
| G-17 | No sample, so `sample_ref: PIN-0000` everywhere | Absence is by design (defensive repo). The pin schema is ready; nothing to pin. |
| G-21 | Captures are not reproducible | `tools/evtx_to_fixture.py` records the input hash, the config hash and the evaluator's verdict, so a captured fixture is tied to the box it came from - but not to an image anyone can rebuild. | `telemetry/lab-image.json` declares the intended host (Windows build, Sysmon version, required logs, audit policy, UTC clock) and every capture records which values it could report against it; a capture from a different build, or from no stated build, refuses to be filed as a fixture. **Still open for the image itself:** no VM was built from this manifest. This makes a capture attestable, not reproducible - that needs a lab. |
| G-22 | No baseline capture has been taken | `tools/verify_baseline.py` now exists and says exactly what a capture is missing; the capture itself is still G-02. |

---


## How to close P0 without writing a rule

```bash
# 1. clean VM, Internal network, snapshot
# 2. install Sysmon with the pinned config, then confirm what Sysmon actually
#    loaded matches the repo copy (it silently falls back to a default config if
#    the schema version is too new, which drops every selection)
sysmon64.exe -accepteula -i telemetry/sysmon-config.xml
sysmon64.exe -c > installed.xml     # diff by eye against telemetry/sysmon-config.xml

# 3. idle 24 h on the clean box, then take the baseline - this closes G-02
wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml /e:true > baseline.xml
python3 tools/verify_baseline.py --input baseline.xml --json baseline/report.json
#    Reports per rule: EventIDs present, EventIDs missing, fields the capture
#    does not carry. A rule whose event never appears is unmatched, not quiet.

# 4. for each rule, print its capture procedure and run it - this closes G-01
python3 tools/capture_kit.py --rule <id-prefix>
```

Step 3 is one command and one day of waiting for a machine, and it is the single
highest-value thing anyone can do to this repository. Everything else here is
already mechanically verified.

## Closed since this register was written

Each of these was a real defect, not a wishlist item. The "Closed by" column
names the code or gate stage that now fails without it — no entry here is closed
because a paragraph was added.

| ID | Gap | Closed by |
|---|---|---|
| G-08 | File and registry **reads** are unobserved until a SACL exists | `tools/build_sacl_script.py` derives the SACL targets from the rules that read a 4663 field - exactly one rule does, and the generator fails when that count and the targets disagree. `deploy/telemetry/set-sacls.ps1` backs up each ACL, verifies the SACL reads back, and has `-Rollback`. **The script has never been run on Windows** - there is no PowerShell here, and the tests check its shape rather than its effect |
| G-12 | Beacon jitter is not detected | `analytics/beacon_jitter.py`: inter-arrival analysis with a KS-style test, driven by the emulator's own output; a constant interval fails it |
| G-13 | The stage0 → stage1 join is not implemented | `analytics/stage_join.py`: `ParentProcessGuid` join with an explicit no-join path, tested on both a joined and a deliberately unjoined capture |
| G-14 | Five correlations are Splunk-only | `ci/convert_check.py` measures the 5 unsupported rules and `deploy/build_bundle.py` refuses to ship them as if they converted |
| G-15 | No `1 of` cross-source campaign rule | `sigma/campaign_implant_sequence.yml`, cross-source by design, evaluated by the corpus evaluator |
| G-16 | YARA rules have no corpus | `tools/build_yara_corpus.py` + 12 generated near-miss files; widening the rule's branch fires on a benign file that carries a real indicator for a real reason |
| G-18 | Triage steps are untested | `tools/generate_playbooks.py` + `response/check_playbooks.py`: all 39 playbooks verified against the fields their rules actually read. **Still not worked by a human** |
| G-19 | `attack/cache/` is 55 MB and gitignored | `tools/verify_pins.py` separates *verified from bytes* from *derived-only*, and catches a review measured against a tree that has since moved |
| G-20 | No pre-commit hook | `.githooks/pre-commit`: lint, tests, fixture freshness - the same three things, before the commit exists |
| G-27 | **No deployment procedure** | The repo could emit 39 queries and a manifest but said nothing about ingesting telemetry, mapping `EventCode`->`EventID`, or applying suppression. `docs/deployment.md` now covers all of it, and `tools/check_deployment_doc.py` verifies the half that can be verified here: every path it names exists, every count matches (`36/39` Splunk, `32/39` Elastic and Kusto, read from `conversion.json`), and the four commands that depend only on this repo are executed on every gate run. **The other half has never run** - installing Sysmon, loading saved searches, applying a SACL on Windows, producing an alert. That half is named, not implied |
| G-28 | Field-name mapping is vendor-specific | `telemetry/field-map.json` names all 36 fields a rule reads on Splunk, Elastic and Kusto; generated configs are checked in the gate. **Still not executed against a live platform** |
| G-29 | No saved-search packaging | `tools/build_saved_searches.py`: installable, disabled, uniquely named, verified by test |
| G-30 | No alert-quality feedback loop | `metrics/tuning_log.json` + `tools/tune.py`: an observation without a rule that claims it fails the gate |
| G-31 | No dependency pinning | `requirements.txt` with hashes; stage 0 fails when the environment drifts from it |
| G-32 | The emulator was never checked against its rules | `tools/emulate.py --verify`: every descriptor is evaluated against the rule it claims to feed |
| G-33 | **Fake Zeek** | Two code blocks fenced as Zeek called functions Zeek does not have, so a reader who pasted them got a syntax error and no explanation. Now labelled pseudocode beside the real log fields, with a `zeek-cut` command that works |
| G-34 | The defensive-only claim was prose | `tests/test_scope.py`: no binary artifacts, no offensive tooling, no live C2 |
| G-35 | No Python linter or formatter | `ruff check .` as gate stage 2, configured to catch undefined names and closures rather than style |
| G-36 | No release or change discipline | `tools/release.py`: version derived from the changelog, digest over content, every commit must be recorded |
| G-37 | No upstream Sigma rule overlap check | `tools/sigmahq_overlap.py`: 3,164-rule pinned snapshot, family/product/technique/directed-coverage join; **no duplicate, no divergence**, two ancestor-path artefacts recorded as artefacts |
| G-38 | **A rule's installer filter was dead code.** `runkey_schtask_startup_persistence` negated a filter on `ParentImage` - but its `sel_runkey` branch selects Sysmon 12-14, registry events that carry the writing process in `Image` and have no parent field at all. The filter evaluated against a missing key, returned False, and the rule fired on **every MSI install**. It was reviewed, tested, converted to three backends, and covered by a playbook, because the fixture it was tested against contained only the attacker-shaped event and never the installer the filter existed for. | `tests/test_field_plausibility.py`: asserts that in any rule negating a filter, every selected branch can be rejected by at least one filter, and that a filter only counts if the branch's events can carry the field it tests. The fixture now carries both installer events as `must_not_match`, so the broken rule fails evaluation with `FP failed` and the fixed one passes. |
| G-39 | **The evaluator answered a different question than Sigma asks.** Ten defects, each of which made a rule silently miss traffic it was written for: case-sensitive string matching (Sigma is case-insensitive unless `\|cased`), `\|lt`/`\|gt`/`\|lte`/`\|gte` unimplemented and falling through to string equality, unknown modifiers answered with a quiet `False`, `all of them` always false, `event_count` ignoring its `timespan`, plain `temporal` letting two members consume one event, correlation `gt`/`lte` ignored, `count() by X` ignoring the group, and `timeframe` ignored. Every fixture passed throughout, because a fixture and its rule were generated from the same assumption. | `tests/test_evaluator_semantics.py` (46 tests) holds the specification, not the implementation: case, all five threshold operators, the window in both directions, distinct-event consumption, and a probe table asserting every declared modifier actually answers. `tools/generate_fixtures.py` now emits a spread-out negative for every count rule, which fails against the old code on all three. |
| G-40 | **The register's own count could not fail, and its checks were one-directional.** The prose said "39 gaps - 17 open, 22 closed" and the test that was supposed to check it asserted that the number appeared *somewhere* in the document - so adding a 40th gap passed, because its own row contains "40". Rows were appended at the bottom of the closed table for several passes, leaving G-08 after G-19 and G-39 after G-36, and nothing looked at order. Three subsection headers (P2, P2b, P2c) carried column headings and no rows, which reads as "nothing found here" beside sections that plainly had. | `tests/test_gap_register.py` parses the summary sentence and compares all three numbers to the rows, requires gap numbers to run 1..N with no reuse, and requires each table to read in number order; `tests/test_assessment_counts.py` derives the open/closed split from the tables rather than from the prose. Verified by five mutations - reordering, reusing a number, raising either count, and adding an unrecorded gap - each of which now fails. |
| G-41 | **A detection with two implementations and no link between them.** `sigma/network/suricata_xid_xseq.rules` implements the same detection as `sigma/beacon_custom_headers.yml` - the `X-Id`/`X-Seq` header pair and the `/poll?id=&seq=` shape - and nothing connected the two. The Sigma rule ran against fixtures on every gate; the signatures were only parsed for syntax. Renaming a matched header in the `.rules` file passed all 332 tests, so a sensor and a SIEM would disagree about what one detection is, and the signatures shipped as an orphan that no artifact or count mentioned. | `tests/test_suricata_parity.py` makes the relation explicit in both files and checks it in both directions: the rule declares the file, the sids and the literals it shares, and the signature file names the rule. It matches on `content:`/`pcre:` arguments only - the first version accepted `X-Id` because it appeared in a `msg:` string. Verified by six mutations: renaming a matched header, changing a sid, dropping either link, emptying the token list, deleting the file, and adding an unclaimed signature file. |
| G-42 | **One new rule failed nineteen tests and named no command.** Every generator had a `--check` mode and no two of them agreed on order: `build_bundle` had to run before `build_savedsearches`, `convert_check` before `generate_matrix`, and nine artifacts (matrix, navigator layer, playbooks, joins, SACL script, YARA corpus, conversion stamp, bundle, saved searches) were produced by nine scripts a contributor had to find in `ci/gate.sh` and run by hand. `CONTRIBUTING.md` named three. | `tools/refresh.py`: one command in the one correct order, with `--check` that reports staleness and restores anything a check-mode-less generator rewrote, so a check is never a write in disguise. `ci/gate.sh` runs it, and `tests/test_refresh.py` asserts that every generator the gate invokes is in the refresh path - dropping the matrix step still passed the new-rule test until that check existed. It deliberately does not touch fixtures or ceilings, and prints what it cannot do. |
| G-43 | **A playbook told the analyst to check fields the alert does not carry.** The false-positive paragraph was chosen by ATT&CK technique family, so the T1071 text - written for the custom-header rule and naming `X-Id`, `X-Seq` and a cookie - was handed to a netflow rule that reads only `destination_port` and `DestinationHostname`, and to a proxy user-agent rule. The checker accepted it: its only test was `len(fp) > 80`, and its field warnings used a shape heuristic that called `cs-header-Cookie` a value (so it checked nothing) and `X-Seq` a field (so it produced 15 false warnings on a clean tree). | `tools/generate_playbooks.py` falls back to a paragraph built from the fields the rule actually reads when the family text names fields it does not; `response/check_playbooks.py` gains a false-positive check and resolves field-vs-value by looking the token up against every field in the repository instead of guessing from capitalisation. Fifteen warnings became zero, and the two invented-field tests still fire. |
| G-44 | **The gate passed on 3.11 and failed on 3.10.** Three files called `datetime.UTC`, added in 3.11. The Python floor was declared as 3.9 and enforced by a test that parsed every file with 3.9 *grammar* - which cannot see a standard-library attribute that does not exist yet. The failure surfaced only when CI started testing 3.10, and the real floor is 3.10 because pySigma 1.5.1 requires it, so `check_env.py` was refusing nothing. | `datetime.timezone.utc` everywhere, floor declared as 3.10 in `ci/check_env.py`, the grammar test moved to 3.10, and `test_no_stdlib_attribute_newer_than_the_floor` names the APIs that postdate the floor (`datetime.UTC`, `StrEnum`, `itertools.batched`, `Path.walk`) and fails on any use in code. Verified by putting `datetime.UTC` back: the test names the file and the attribute. |

