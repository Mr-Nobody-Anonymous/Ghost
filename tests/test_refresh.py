"""`tools/refresh.py` is the repair path for a new rule; it must be tested.

Adding one rule failed nineteen tests, each naming a symptom and none naming a
command. The tool that fixes that is only worth having if two things hold: its
`--check` actually notices a stale tree (a check that cannot fail is the defect
this repository keeps finding), and its default leaves an already-current tree
byte-identical (a "fixer" that rewrites files every run is G-23 again).

Both are asserted here by driving the real tool as a subprocess, because the
failure mode is in the script's own sequencing - `build_bundle` before
`build_savedsearches`, `convert_check` before `generate_matrix` - not in a
function anyone would call directly.
"""
import pathlib
import subprocess
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "refresh.py"


def refresh(*args):
    return subprocess.run([sys.executable, str(TOOL), *args],
                          cwd=ROOT, capture_output=True, text=True)


class RefreshTest(unittest.TestCase):
    def test_the_tool_exists_and_has_its_own_docstring(self):
        self.assertTrue(TOOL.is_file())
        self.assertIn("Regenerate every artifact",
                      TOOL.read_text(encoding="utf-8")[:400])

    def test_check_passes_on_a_current_tree(self):
        """One invocation, because each costs a full refresh of the tree."""
        r = refresh("--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("every generated artifact is current", r.stdout)
        # The boundary is the useful part; silence would read as "all done".
        self.assertIn("Not derivable", r.stdout)
        for artifact in ("metrics/ceilings.json", "CHANGELOG.md", "fixtures/"):
            self.assertIn(artifact, r.stdout,
                          f"refresh does not name {artifact} as hand-written")

    def test_check_notices_a_rule_the_artifacts_do_not_know_about(self):
        """The exact scenario the tool exists for: a new rule, stale matrix."""
        rule = ROOT / "sigma" / "_refresh_probe.yml"
        base = yaml.safe_load((ROOT / "sigma" / "autorun_inf_writes.yml")
                              .read_text(encoding="utf-8"))
        doc = dict(base)
        doc["id"] = "99999999-8888-4777-8666-555555555555"
        doc["title"] = "Refresh probe rule"
        doc["dedup_key"] = f"rule:{doc['id']}:host:user"
        doc["detection"] = {"selection": {"Image|endswith": "\\probe.exe"},
                            "condition": "selection"}
        rule.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        try:
            # Snapshot every file a refresh can write, so the cleanup can put
            # back exactly what it found.
            watch = ["attack/conversion.json", "attack/matrix.md",
                     "attack/navigator-layer.json"]
            watch += [f"response/rules/{p.name}" for p in
                      (ROOT / "response" / "rules").glob("*.md")]
            before_run = {rel: (ROOT / rel).read_bytes()
                          for rel in watch if (ROOT / rel).is_file()}
            before = (ROOT / "attack" / "matrix.md").read_text(encoding="utf-8")
            r = refresh("--check")
            self.assertEqual(r.returncode, 1,
                             "a rule the matrix has never seen was reported as "
                             f"current:\n{r.stdout}")
            self.assertIn("stale", r.stdout)
            self.assertIn("run python3 tools/refresh.py", r.stdout)
            self.assertEqual(
                (ROOT / "attack" / "matrix.md").read_text(encoding="utf-8"),
                before, "--check must not write")
            # And the repair path works.
            fixed = refresh()
            self.assertEqual(fixed.returncode, 0, fixed.stdout + fixed.stderr)
            after = refresh("--check")
            self.assertEqual(after.returncode, 0,
                             f"a refresh left the tree stale:\n{after.stdout}")
        finally:
            rule.unlink(missing_ok=True)
            # Restore only the files this test changed. `git checkout --
            # response/` looked tidier and was wrong: it discards uncommitted
            # work in progress, so during development this test silently
            # reverted the playbooks that generate_playbooks.py had just
            # written, and the gate failed with "playbook is stale" on a tree
            # that was current before the test ran.
            for rel, data in before_run.items():
                (ROOT / rel).write_bytes(data)
            (ROOT / "response" / "rules" /
             "99999999-8888-4777-8666-555555555555.md").unlink(missing_ok=True)
            (ROOT / "fixtures" / "per_rule" /
             "99999999-8888-4777-8666-555555555555.json").unlink(missing_ok=True)
            (ROOT / "fixtures" / "negative" /
             "99999999-8888-4777-8666-555555555555.json").unlink(missing_ok=True)

    def test_every_generator_the_gate_runs_is_in_the_refresh_path(self):
        """The step list must not silently lose one.

        Deleting the matrix step still failed the new-rule test, because the
        playbook step fails first - so a missing step hides behind another
        failing step and the repair path quietly stops being complete. Compare
        the list against the generators `ci/gate.sh` actually invokes.
        """
        gate = (ROOT / "ci" / "gate.sh").read_text(encoding="utf-8")
        invoked = {line.split()[1] for line in gate.splitlines()
                   if line.startswith("python3 ") and len(line.split()) > 1
                   and line.split()[1].endswith(".py")}
        generators = {s for s in invoked if any(
            s.startswith(prefix) for prefix in
            ("tools/generate_", "tools/export_", "tools/build_",
             "deploy/build_", "ci/convert_check.py"))}
        source = (ROOT / "tools" / "refresh.py").read_text(encoding="utf-8")
        for gen in sorted(generators):
            with self.subTest(generator=gen):
                self.assertIn(gen, source,
                              f"{gen} runs in the gate but refresh.py never "
                              f"calls it, so its artifact has no repair path")

    def test_declared_artifacts_exist(self):
        """Every artifact a step claims must be a real path."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("refresh", TOOL)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        missing = [a for _, _, artifacts in module.STEPS for a in artifacts
                   if not (ROOT / a).exists()]
        self.assertEqual(missing, [],
                         f"refresh names artifacts that do not exist: {missing}")


if __name__ == "__main__":
    unittest.main()
