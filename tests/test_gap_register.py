"""The gap register must not lie about what is closed.

Twice during this project a gap row was edited to describe a fix while the row
stayed in the Open section, so the document said both things at once and read as
"open" to anyone skimming it. The section a row lives in is the claim; this test
enforces that the claim is unambiguous.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTER = ROOT / "docs" / "gap-register.md"

# Every gap that is closed, and the gate stage or test that closes it. If a row
# moves out of Open, it must appear here and the referenced evidence must exist.
CLOSED_WITH_EVIDENCE = {
    "G-08": "deploy/telemetry/set-sacls.ps1",
    "G-27": "tools/check_deployment_doc.py",
    "G-33": "telemetry/data-sources.md",
    "G-12": "analytics/beacon_jitter.py",
    "G-13": "analytics/stage_join.py",
    "G-14": "ci/convert_check.py",
    "G-15": "sigma/campaign_implant_sequence.yml",
    "G-16": "tools/build_yara_corpus.py",
    "G-18": "response/check_playbooks.py",
    "G-19": "tools/verify_pins.py",
    "G-20": ".githooks/pre-commit",
    "G-28": "telemetry/field-map.json",
    "G-29": "deploy/build_bundle.py",
    "G-30": "tools/tuning_log.py",
    "G-31": "requirements.txt",
    "G-32": "emulation/verify_emulation.py",
    "G-34": "tests/test_scope.py",
    "G-35": "pyproject.toml",
    "G-36": "tools/release.py",
    "G-37": "tools/sigmahq_overlap.py",
    "G-39": "tests/test_evaluator_semantics.py",
}


SUMMARY_RE = re.compile(
    r"\*\*Now:\s*(\d+)\s*gaps?\s*[-–]\s*(\d+)\s*open,\s*(\d+)\s*closed")


def section_of_rows(text):
    section, where = None, {}
    for line in text.splitlines():
        if line.startswith("## "):
            section = line
        match = re.match(r"^\|\s*(G-\d+)\s*\|", line)
        if match:
            where.setdefault(match.group(1), []).append(section)
    return where


class RegisterTest(unittest.TestCase):
    def setUp(self):
        self.text = REGISTER.read_text(encoding="utf-8")
        self.where = section_of_rows(self.text)

    def test_no_gap_appears_twice(self):
        dupes = {k: v for k, v in self.where.items() if len(v) > 1}
        self.assertEqual(dupes, {},
                         "a gap listed in two sections makes the register read "
                         "as open and closed at once")

    def test_every_gap_is_accounted_for(self):
        highest = max(int(g.split("-")[1]) for g in self.where)
        missing = [f"G-{i:02d}" for i in range(1, highest + 1)
                   if f"G-{i:02d}" not in self.where]
        self.assertEqual(missing, [], "a gap was dropped from the register")

    def test_closed_gaps_are_not_in_the_open_section(self):
        wrong = [g for g in CLOSED_WITH_EVIDENCE
                 if any(s and "Open" in s for s in self.where.get(g, []))]
        self.assertEqual(wrong, [],
                         "these are implemented but still listed as open")

    def test_every_closed_gap_names_evidence_that_exists(self):
        absent = {g: path for g, path in CLOSED_WITH_EVIDENCE.items()
                  if not (ROOT / path).exists()}
        self.assertEqual(absent, {},
                         "a gap closed by a file that does not exist is a gap "
                         "closed by a sentence")

    def test_open_gaps_are_all_blocked_on_the_physical_lab_or_a_platform(self):
        """The honest boundary. An 'open' gap that could be closed with code
        means the work stopped early, not that the work needs a VM."""
        exempt = {
            "G-27",  # deployment procedure: written and reviewed, never run
            "G-33",  # Zeek blocks: labelled pseudocode, cannot be run here
        }
        open_gaps = {g for g, secs in self.where.items()
                     if any(s and "Open" in s for s in secs)}
        for gap in open_gaps - exempt:
            row = next(line for line in self.text.splitlines()
                       if re.match(rf"^\|\s*{gap}\s*\|", line))
            self.assertTrue(
                any(word in row.lower() for word in
                    ("lab", "capture", "vm", "sample", "host", "edr", "proxy",
                     "baseline", "measured", "bench", "run", "platform")),
                f"{gap} is open and its row does not say what it needs: {row[:160]}")

    def test_the_register_states_the_count_it_actually_has(self):
        """The prose must quote the number the rows add up to.

        This used to assert `assertIn(str(total), text)`, which searched the
        whole document for the digits: adding a 40th gap passed, because the
        row `G-40` contains "40" and nothing compared it to the summary line.
        Parsing the summary sentence is the point - a count nobody can check is
        the thing this register exists to avoid. The open/closed totals are
        parsed too, since they are the half readers actually rely on.
        """
        open_n = len([g for g, s in self.where.items()
                      if any(x and "Open" in x for x in s)])
        total = len(self.where)
        self.assertGreater(total, 0, "the register parsed as empty")

        summary = self.summary_counts()
        self.assertIsNotNone(
            summary,
            "the register has no '**Now: N gaps - A open, B closed.**' line; "
            "the count must be stated in a form a test can read")
        stated_total, stated_open, stated_closed = summary
        self.assertEqual(
            (stated_total, stated_open, stated_closed),
            (total, open_n, total - open_n),
            f"the register has {total} rows ({open_n} open, {total - open_n} "
            f"closed) but its summary says {stated_total} gaps - {stated_open} "
            f"open, {stated_closed} closed")

    def summary_counts(self):
        """(total, open, closed) from the bold summary line, or None."""
        m = SUMMARY_RE.search(self.text)
        return tuple(int(x) for x in m.groups()) if m else None

    def test_gaps_are_numbered_without_gaps_or_reuse(self):
        """G-01..G-N, each exactly once.

        The register is read as a sequence of numbered findings, and several
        other checks key rows by ID. A duplicate number would silently make
        `section_of_rows` treat one gap as appearing twice - or, worse, make a
        missing gap look present because a second row reused the number.
        """
        numbers = sorted(int(g.split("-")[1]) for g in self.where)
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)),
                         "gap numbers are not 1..N with no repeats")
        self.assertEqual(len(self.where), len(numbers), "a gap number is reused")

    def test_rows_within_each_table_are_in_number_order(self):
        """A table out of order hides the gap someone just added.

        Rows were appended to the bottom of the closed table for several
        passes, so G-08 and G-18 sat after G-19 and G-39 after G-36, while
        G-33 sat above G-27. Nothing failed, because nothing looked at order.

        Checked per table rather than per section: the register is ordered by
        cost, so a section legitimately mixes numbers (P3 holds the cheap
        G-17, G-21, G-22 after G-26 in P1). Within one table there is no such
        excuse - rows are numbered as they are found, so they read in order.
        """
        for label, rows in self.tables():
            with self.subTest(table=label):
                self.assertEqual(
                    rows, sorted(rows),
                    f"{label}: rows are out of order: {rows}")

    def tables(self):
        """[(label, [gap numbers])] for each contiguous block of gap rows."""
        out, current, start = [], [], None
        for n, line in enumerate(self.text.splitlines(), 1):
            m = re.match(r"^\|\s*G-(\d+)\s*\|", line)
            if m:
                current.append(int(m.group(1)))
                start = start or n
            elif current:
                out.append((f"table at line {start}", current))
                current, start = [], None
        if current:
            out.append((f"table at line {start}", current))
        return out


if __name__ == "__main__":
    unittest.main()
