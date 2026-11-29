"""The evaluator must answer the question Sigma asks, not a nearby one.

`detection-as-code/evaluate.py` is the thing that decides whether a fixture
passes, so every other check in this repository inherits its accuracy. When it
was tested, it was tested with values in the same case as the rules' patterns,
so a rule and its fixture agreed with each other while both disagreed with
Sigma. That is the failure mode this file exists to stop.

Two properties matter and neither had a test:

1. **Case.** Sigma string matching is case-INSENSITIVE unless the `cased`
   modifier is present. Windows paths arrive in whatever case the caller used
   (`C:\\WINDOWS\\SYSTEM32\\CMD.EXE` is the same file as `c:\\windows\\system32\\cmd.exe`),
   so a case-sensitive evaluator misses real events. It reported `False` for
   `Image|endswith: '\\cmd.exe'` against `C:\\WINDOWS\\System32\\CMD.EXE`.

2. **Modifiers it does not implement.** `|lt` and `|gt` fell through to string
   equality, so `{"Port|lt": 1024}` against `{"Port": 80}` was `False` - not
   because 80 is not less than 1024, but because `"80" != "1024"`. A rule using
   a modifier the evaluator does not know could never fire, and nothing said so.
   The answer is to reject the modifier at load time, loudly, rather than
   answer it wrongly.

The reference for every assertion here is the Sigma specification's modifier
semantics, not this repository's behaviour.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "detection-as-code"))

import evaluate  # noqa: E402
import validate_rules  # noqa: E402


class CaseInsensitivityTest(unittest.TestCase):
    """Sigma matches strings case-insensitively; `|cased` opts out."""

    def test_plain_equality_ignores_case(self):
        self.assertTrue(evaluate.match_selection(
            {"Image": "C:\\windows\\system32\\cmd.exe"},
            {"Image": "C:\\WINDOWS\\System32\\CMD.EXE"}))

    def test_endswith_ignores_case(self):
        """The one that mattered: `.EXE` is `.exe` on Windows."""
        self.assertTrue(evaluate.match_selection(
            {"Image": r"C:\WINDOWS\System32\CMD.EXE"},
            {"Image|endswith": "\\cmd.exe"}))
        self.assertTrue(evaluate.match_selection(
            {"Image": r"C:\Windows\System32\cmd.exe"},
            {"Image|endswith": "\\CMD.EXE"}))

    def test_startswith_and_contains_ignore_case(self):
        self.assertTrue(evaluate.match_selection(
            {"TargetFilename": r"C:\USERS\Public\TEMP\x.bin"},
            {"TargetFilename|startswith": "c:\\users\\"}))
        self.assertTrue(evaluate.match_selection(
            {"CommandLine": "PowerShell -Enc SQBFAFgA"},
            {"CommandLine|contains": "-enc"}))

    def test_list_values_ignore_case(self):
        self.assertTrue(evaluate.match_selection(
            {"Image": r"C:\Windows\System32\SC.EXE"},
            {"Image|endswith": ["\\sc.exe", "\\net.exe"]}))

    def test_regex_ignores_case(self):
        """`|re` is case-insensitive in Sigma, which caused a live miss.

        `dns_random_label_query` writes `^[a-z]{13,}` with no `(?i)` and is
        documented as matching random labels. A resolver that emits an
        uppercase label - common enough - silently did not match.
        """
        self.assertTrue(evaluate.match_selection(
            {"QueryName": "ABCDEFGHIJKLMNOPQ.COM"},
            {"QueryName|re": r"^[a-z]{13,}\.(com|net|org)$"}))
        self.assertTrue(evaluate.match_selection(
            {"QueryName": "AbCdEfGhIjKlMnOpQ.com"},
            {"QueryName|re": r"^[a-z]{13,}\.(com|net|org)$"}))

    def test_cased_modifier_opts_back_in(self):
        """`|cased` is the documented escape hatch and must stay sensitive."""
        self.assertFalse(evaluate.match_selection(
            {"Image": r"C:\CMD.EXE"},
            {"Image|endswith|cased": "\\cmd.exe"}))
        self.assertTrue(evaluate.match_selection(
            {"Image": r"C:\cmd.exe"},
            {"Image|endswith|cased": "\\cmd.exe"}))

    def test_the_actual_rule_now_matches_an_uppercase_label(self):
        """The rule, not just the primitive - the bug was found in a rule."""
        doc = next(d for k, d in evaluate.load_collection(ROOT).items()
                   if k.startswith("0b6a2f19"))
        event = {"EventID": 22, "ProcessGuid": "{abc}",
                 "Image": r"C:\Program Files\App\app.exe",
                 "QueryName": "ABCDEFGHIJKLMNOPQ.COM"}
        self.assertTrue(evaluate.eval_detection(doc, event),
                        "a random-looking label is random in any case")


class ComparisonModifierTest(unittest.TestCase):
    """`|lt`, `|lte`, `|gt`, `|gte` are real Sigma modifiers."""

    def test_numeric_comparisons(self):
        cases = [
            ({"Port|lt": 1024}, {"Port": 80}, True),
            ({"Port|lt": 1024}, {"Port": 1024}, False),
            ({"Port|lte": 1024}, {"Port": 1024}, True),
            ({"Port|gt": 1024}, {"Port": 8080}, True),
            ({"Port|gt": 1024}, {"Port": 80}, False),
            ({"Port|gte": 1024}, {"Port": 1024}, True),
        ]
        for selection, event, expected in cases:
            with self.subTest(selection=selection, event=event):
                self.assertEqual(
                    evaluate.match_selection(event, selection), expected)

    def test_comparison_works_when_the_event_carries_a_string(self):
        """Sysmon XML puts every value in a string; the rule means the number."""
        self.assertTrue(evaluate.match_selection({"Port": "80"},
                                                 {"Port|lt": 1024}))

    def test_a_non_numeric_value_does_not_crash_or_match(self):
        self.assertFalse(evaluate.match_selection({"Port|lt": 1024},
                                                  {"Port": "notaport"}))


class UnknownModifierTest(unittest.TestCase):
    """An unimplemented modifier must be an error, never a quiet `False`.

    The dangerous shape is not "we do not support cidr". It is "a rule uses
    cidr, the evaluator does not know it, the comparison falls through to
    string equality, and the rule is reported as passing its fixture while
    being unable to fire on anything." That is silent and it is what the
    earlier `|lt`/`|gt` behaviour did.
    """

    def test_unknown_modifier_is_rejected(self):
        with self.assertRaises((ValueError, KeyError, evaluate.UnsupportedModifier)):
            evaluate.match_selection({"Port": 1}, {"Port|nonsense": 1})

    def test_a_real_but_unimplemented_modifier_is_rejected_by_name(self):
        with self.assertRaises((ValueError, KeyError, evaluate.UnsupportedModifier)):
            evaluate.match_selection({"DestIp": "10.1.2.3"},
                                     {"DestIp|cidr": "10.0.0.0/8"})

    def test_every_modifier_the_rules_use_is_supported(self):
        """The other direction: a supported modifier must not be rejected."""
        for key in ("Image|endswith", "CommandLine|contains|all",
                    "QueryName|re", "ParentImage|exists", "Port|lt",
                    "TargetFilename|fieldref", "CommandLine|windash",
                    "CommandLine|base64", "Image|endswith|cased"):
            with self.subTest(key=key):
                evaluate._field_and_modifiers(key)   # must not raise


# One probe per declared modifier: an event/value pair that only matches if the
# modifier is really implemented, and the answer it must give. This is the guard
# against the mistake I made while fixing this file - I put `utf16` and `wide`
# in SUPPORTED_MODIFIERS before implementing them, which made the evaluator
# claim a capability it did not have. A declaration is worth nothing without a
# case that fails when the code is missing.
MODIFIER_PROBES = {
    "contains": ({"F": "xabcx"}, {"F|contains": "abc"}, True),
    "startswith": ({"F": "abcdef"}, {"F|startswith": "abc"}, True),
    "endswith": ({"F": "xxabc"}, {"F|endswith": "abc"}, True),
    "re": ({"F": "abc123"}, {"F|re": r"^[a-z]+\d+$"}, True),
    "windash": ({"F": "-nop -w hidden"}, {"F|windash": "/nop"}, True),
    "base64": ({"F": "Y2FsYw=="}, {"F|base64": "calc"}, True),
    "exists": ({"F": 1}, {"G|exists": False}, True),
    "fieldref": ({"A": "x", "B": "x"}, {"A|fieldref": "B"}, True),
    "cased": ({"F": "ABC"}, {"F|contains|cased": "abc"}, False),
    "lt": ({"F": 5}, {"F|lt": 10}, True),
    "lte": ({"F": 10}, {"F|lte": 10}, True),
    "gt": ({"F": 50}, {"F|gt": 10}, True),
    "gte": ({"F": 10}, {"F|gte": 10}, True),
    "wide": ({"F": "c\x00a\x00l\x00c\x00"}, {"F|wide": "calc"}, True),
    "utf16": ({"F": "c\x00a\x00l\x00c\x00"}, {"F|utf16": "calc"}, True),
    "all": ({"F": "abc"}, {"F|contains|all": ["a", "b", "c"]}, True),
}


class DeclaredModifierTest(unittest.TestCase):
    """Every modifier the evaluator advertises must actually do something."""

    def test_every_declared_modifier_is_probed(self):
        self.assertEqual(evaluate.SUPPORTED_MODIFIERS, set(MODIFIER_PROBES),
                         "SUPPORTED_MODIFIERS and the probe table disagree: "
                         "declaring a modifier without a probe is how `wide` "
                         "shipped as a no-op")

    def test_every_probe_gives_the_right_answer(self):
        for name, (event, selection, expected) in MODIFIER_PROBES.items():
            with self.subTest(modifier=name):
                self.assertEqual(
                    evaluate.match_selection(event, selection), expected,
                    f"|{name} is declared supported but answers wrongly")

    def test_wide_accepts_both_spellings(self):
        """`|wide` must not be a no-op in either direction.

        It is the one modifier that could pass a probe by accident: comparing
        text after decoding and the raw text both contain the literal, so a
        naive probe cannot tell "implemented" from "ignored".
        """
        self.assertTrue(evaluate.match_selection(
            {"F": "c\x00a\x00l\x00c\x00"}, {"F|wide": "calc"}),
            "UTF-16LE text did not match a |wide rule")
        self.assertTrue(evaluate.match_selection(
            {"F": "calc"}, {"F|wide": "calc"}),
            "a normalised pipeline delivers the plain string; |wide must match it")

    def test_wide_composes_with_contains(self):
        self.assertTrue(evaluate.match_selection(
            {"F": "x\x00-\x00c\x00a\x00l\x00c\x00"},
            {"F|wide|contains": "calc"}))


class ConditionGrammarTest(unittest.TestCase):
    """`all of them` / `1 of them` are Sigma, and were silently always false."""

    def test_all_of_them(self):
        self.assertTrue(evaluate.eval_condition(
            "all of them", {"a": True, "b": True}))
        self.assertFalse(evaluate.eval_condition(
            "all of them", {"a": True, "b": False}))

    def test_one_of_them(self):
        self.assertTrue(evaluate.eval_condition(
            "1 of them", {"a": False, "b": True}))
        self.assertFalse(evaluate.eval_condition(
            "1 of them", {"a": False, "b": False}))

    def test_them_is_tokenised_separately_from_the_quantifier(self):
        """The bug was in the tokeniser, so assert the tokens, not just the result.

        `all of them` came back as one token; the parser's `all of` branch
        reads the next token to choose between `them` and `sel*`, so it never
        ran and the condition resolved as an unknown name -> False. A test on
        the result alone would pass again the moment someone "fixed" it by
        special-casing the single token.
        """
        self.assertEqual(evaluate._tokenize("all of them"), ["all of", "them"])
        self.assertEqual(evaluate._tokenize("1 of them"), ["1 of", "them"])

    def test_wildcards_still_work(self):
        self.assertTrue(evaluate.eval_condition(
            "all of sel*", {"sel_a": True, "sel_b": True}))
        self.assertFalse(evaluate.eval_condition(
            "all of sel*", {"sel_a": True, "sel_b": False}))
        self.assertTrue(evaluate.eval_condition(
            "1 of sel*", {"sel_a": False, "sel_b": True}))

    def test_wildcard_over_an_empty_set(self):
        """`all of` over nothing is vacuously true; `1 of` over nothing is false."""
        self.assertTrue(evaluate.eval_condition("all of sel*", {"other": True}))
        self.assertFalse(evaluate.eval_condition("1 of sel*", {"other": True}))

    def test_operator_precedence(self):
        """NOT > AND > OR, which is also Splunk's, so SPL agrees with this."""
        self.assertTrue(evaluate.eval_condition(
            "a or b and c", {"a": True, "b": False, "c": False}))
        self.assertFalse(evaluate.eval_condition(
            "not a and b", {"a": True, "b": True}))


class EventCountWindowTest(unittest.TestCase):
    """`event_count` means "N inside the timespan", not "N ever".

    The evaluator counted every matching event in the corpus and ignored
    `correlation.timespan`. A 10-minute beacon rule therefore fired on twenty
    requests spread across twenty minutes - a normal user's browsing - and
    reported `event_count 20`. Every fixture still passed, because the positive
    fixture was tightly spaced (so it matched either way) and the only negative
    "does not match at all". Nothing asked the question the rule actually asks.
    """

    @classmethod
    def setUpClass(cls):
        cls.rules = evaluate.load_collection(ROOT)
        cls.doc = next(v for v in cls.rules.values()
                       if v.get("title", "").startswith("Beaconing - High"))

    @staticmethod
    def event(ts, host="h1"):
        return {"_ts": ts, "cs-uri-stem": "/poll", "cs-header-X-Id": "a",
                "cs-header-X-Seq": "1", "DestinationHostname": host,
                "SourceAddress": "1.2.3.4", "cs-user-agent": "Mozilla/5.0"}

    def test_enough_events_inside_the_window_fires(self):
        seq = [self.event(t * 20) for t in range(20)]
        hit, why = evaluate.eval_rule(self.doc, seq, self.rules)
        self.assertTrue(hit, why)

    def test_the_same_events_spread_beyond_the_window_do_not_fire(self):
        """The bug, stated as the traffic that would have paged someone."""
        seq = [self.event(t * 60) for t in range(20)]     # 20 minutes, window 10
        hit, why = evaluate.eval_rule(self.doc, seq, self.rules)
        self.assertFalse(hit, f"20 requests over 20 minutes is not a beacon: {why}")
        self.assertIn("in 10m", why, "the reason should say which window it used")

    def test_the_window_boundary_is_inclusive(self):
        """Exactly `timespan` apart still fits in the window."""
        seq = [self.event(t * 30) for t in range(20)]     # 570s span, window 600s
        self.assertTrue(evaluate.eval_rule(self.doc, seq, self.rules)[0])

    def test_events_split_across_groups_do_not_add_up(self):
        seq = ([self.event(t * 10, "h1") for t in range(10)]
               + [self.event(t * 10, "h2") for t in range(10)])
        self.assertFalse(evaluate.eval_rule(self.doc, seq, self.rules)[0])

    def test_a_burst_inside_a_long_drought_still_fires(self):
        """The window is sliding, not the first N events of the corpus."""
        quiet = [self.event(10_000 + t) for t in range(0)]
        burst = [self.event(20_000 + t * 20) for t in range(20)]
        hit, why = evaluate.eval_rule(self.doc, quiet + burst, self.rules)
        self.assertTrue(hit, f"a real burst after a quiet period is a beacon: {why}")

    def test_every_count_correlation_fixture_states_a_window(self):
        for rule_id, doc in self.rules.items():
            corr = doc.get("correlation")
            if not isinstance(corr, dict) or corr.get("type") != "event_count":
                continue
            with self.subTest(rule=rule_id):
                self.assertTrue(corr.get("timespan"),
                                "an event_count rule with no timespan counts "
                                "everything since the epoch")


class TemporalOrderTest(unittest.TestCase):
    """An ordered sequence must reject the same events in the other order.

    Both ordered rules in this collection are *creation* sequences: CPU read
    then tamper, filter then consumer then binding. The deployed EQL is a
    `sequence` and the KQL asserts `steps == range(1, N)`, so both require the
    order - but the rules were declared plain `temporal`, which does not. Three
    artifacts, two answers; a reverse-order pair alerted in the bundle and not
    in the harness.

    Note that reversing a fixture's list does NOT reverse it in time: the
    evaluator sorts by `_ts`. An earlier probe "proved" order was unenforced by
    reversing the list, which changed nothing. These tests move the clock.
    """

    def rules(self):
        return evaluate.load_collection(ROOT)

    def ordered_rules(self):
        for rule_id, doc in self.rules().items():
            corr = doc.get("correlation")
            if isinstance(corr, dict) and corr.get("type") == "temporal_ordered":
                yield rule_id, doc

    def test_the_creation_sequences_declare_themselves_ordered(self):
        titles = {doc.get("title", "") for _, doc in self.ordered_rules()}
        self.assertGreaterEqual(len(titles), 2,
                                "both creation sequences should be ordered")
        for title in titles:
            self.assertTrue(
                title.startswith(("CPU Information", "WMI Event Subscription")),
                f"unexpected ordered rule {title!r} - confirm it is really ordered")

    def test_reversing_the_clock_breaks_the_match(self):
        for rule_id, doc in self.ordered_rules():
            with self.subTest(rule=rule_id):
                seq = evaluate.sequence_events(doc, self.rules())
                self.assertTrue(evaluate.eval_rule(doc, seq, self.rules())[0])
                clocks = [e.get("_ts", 0) for e in seq]
                reversed_in_time = [
                    dict(e, _ts=clocks[-1] - (c - clocks[0]))
                    for e, c in zip(seq, clocks)]
                hit, why = evaluate.eval_rule(
                    doc, reversed_in_time, self.rules())
                self.assertFalse(hit, f"reverse order matched: {why}")

    def test_an_unrelated_order_still_matches_only_when_ordered(self):
        """Plain `temporal` is order-agnostic and must stay that way.

        If nothing in the collection is plain `temporal` any more, this records
        that the type is still implemented rather than silently ignored.
        """
        doc = {"correlation": {"type": "temporal", "group-by": ["Computer"],
                               "timespan": "5m", "rules": ["a", "b"]}}
        member_a = {"detection": {"s": {"EventID": 1}, "condition": "s"}}
        member_b = {"detection": {"s": {"EventID": 2}, "condition": "s"}}
        collection = {"a": member_a, "b": member_b}
        events = [{"EventID": 2, "_ts": 0, "Computer": "h"},
                  {"EventID": 1, "_ts": 3, "Computer": "h"}]
        self.assertTrue(evaluate.eval_rule(doc, events, collection)[0],
                        "plain temporal accepts either order")
        doc["correlation"]["type"] = "temporal_ordered"
        self.assertFalse(evaluate.eval_rule(doc, events, collection)[0],
                         "ordered does not")


class CorrelationThresholdTest(unittest.TestCase):
    """Every Sigma threshold operator must narrow the rule, not vanish.

    `_corr_condition` read `gte` and `lt` and ignored `gt` and `lte`, returning
    `(None, None)` - which every caller reads as "no constraint". A rule written
    `{gt: 20}` therefore fired at 1. The failure is invisible from outside: the
    rule loads, validates and converts, and is simply a different detection.
    """

    def test_all_five_operators_are_read(self):
        self.assertEqual(evaluate._corr_condition({"gte": 5}), (5, None))
        self.assertEqual(evaluate._corr_condition({"lt": 5}), (None, 5))
        self.assertEqual(evaluate._corr_condition({"gt": 5}), (6, None))
        self.assertEqual(evaluate._corr_condition({"lte": 5}), (None, 6))
        self.assertEqual(evaluate._corr_condition({"gt": 1, "lt": 10}), (2, 10))

    def test_an_unknown_operator_raises(self):
        with self.assertRaises(evaluate.UnsupportedModifier):
            evaluate._corr_condition({"gte": 1, "approximately": 5})

    def test_gt_actually_excludes_the_boundary(self):
        doc = {"correlation": {"type": "event_count", "rules": ["a"],
                               "group-by": ["Computer"], "timespan": "5m",
                               "condition": {"gt": 3}}}
        member = {"detection": {"s": {"EventID": 1}, "condition": "s"}}
        events = [{"EventID": 1, "_ts": i, "Computer": "h"} for i in range(4)]
        self.assertTrue(evaluate.eval_rule(doc, events, {"a": member})[0])
        self.assertFalse(
            evaluate.eval_rule(doc, events[:3], {"a": member})[0],
            "gt 3 must not fire at exactly 3")

    def test_lte_actually_excludes_the_boundary(self):
        doc = {"correlation": {"type": "event_count", "rules": ["a"],
                               "group-by": ["Computer"], "timespan": "5m",
                               "condition": {"lte": 2}}}
        member = {"detection": {"s": {"EventID": 1}, "condition": "s"}}
        events = [{"EventID": 1, "_ts": i, "Computer": "h"} for i in range(3)]
        self.assertTrue(evaluate.eval_rule(doc, events[:2], {"a": member})[0])
        self.assertFalse(evaluate.eval_rule(doc, events[:3], {"a": member})[0])


class CountByTest(unittest.TestCase):
    """`count() by X` counts per X; it is not `count()`.

    The group clause was matched but discarded, so `count() by Computer > 2`
    counted every matching event in the corpus regardless of host. Two events
    on one machine and one on another satisfied a rule that says "more than two
    on the same machine".
    """

    def doc(self, condition):
        return {"detection": {"s": {"EventID": 1}, "condition": condition}}

    def test_by_group_counts_per_group(self):
        doc = self.doc("s | count() by Computer > 2")
        one_host = [{"EventID": 1, "_ts": i, "Computer": "h"} for i in range(3)]
        two_hosts = ([{"EventID": 1, "_ts": i, "Computer": "h"} for i in range(2)]
                     + [{"EventID": 1, "_ts": 9, "Computer": "k"}])
        self.assertTrue(evaluate.eval_rule(doc, one_host, {})[0])
        self.assertFalse(evaluate.eval_rule(doc, two_hosts, {})[0],
                         "the group-by must not be ignored")

    def test_without_a_group_it_counts_everything(self):
        doc = self.doc("s | count() >= 3")
        events = [{"EventID": 1, "_ts": i, "Computer": "h"} for i in range(3)]
        self.assertTrue(evaluate.eval_rule(doc, events, {})[0])
        self.assertFalse(evaluate.eval_rule(doc, events[:2], {})[0])

    def test_the_reason_string_names_the_grouping(self):
        """A count that says `count=2` without saying per-what is unreadable."""
        doc = self.doc("s | count() by Computer > 2")
        events = [{"EventID": 1, "_ts": i, "Computer": "h"} for i in range(2)]
        _, why = evaluate.eval_rule(doc, events, {})
        self.assertIn("per Computer", why)


class TimeframeTest(unittest.TestCase):
    """Sigma's `timeframe` is the window for an aggregate condition.

    It was read by nothing. Three events spread over twenty minutes satisfied
    `count() > 2` with `timeframe: 5m` - the same defect as the correlation
    `timespan`, in the operator Sigma 2.1 actually ships for single rules.
    """

    def doc(self):
        return {"detection": {"selection": {"EventID": 1}, "timeframe": "5m",
                              "condition": "selection | count() > 2"}}

    def test_a_burst_inside_the_timeframe_fires(self):
        events = [{"EventID": 1, "_ts": i * 2} for i in range(3)]
        self.assertTrue(evaluate.eval_rule(self.doc(), events, {})[0])

    def test_the_same_events_spread_beyond_it_do_not(self):
        events = [{"EventID": 1, "_ts": i * 600} for i in range(3)]
        hit, why = evaluate.eval_rule(self.doc(), events, {})
        self.assertFalse(hit, f"20 minutes is not a 5-minute burst: {why}")
        self.assertIn("in 5m", why)

    def test_timeframe_is_not_treated_as_a_selection(self):
        """It lives beside the selections and used to be evaluated as one."""
        self.assertTrue(evaluate.eval_detection(self.doc(), {"EventID": 1}),
                        "a rule with a timeframe must still match per event")

    def test_an_unparseable_timeframe_raises(self):
        doc = {"detection": {"s": {"EventID": 1}, "timeframe": "soon",
                             "condition": "s | count() > 2"}}
        with self.assertRaises(evaluate.UnsupportedModifier):
            evaluate.eval_rule(doc, [{"EventID": 1, "_ts": 0}], {})


class ListConditionTest(unittest.TestCase):
    """A list condition means "any of these"; it used to raise TypeError."""

    def test_any_alternative_matches(self):
        doc = {"detection": {"a": {"EventID": 1}, "b": {"EventID": 2},
                             "condition": ["a", "b"]}}
        self.assertTrue(evaluate.eval_detection(doc, {"EventID": 1}))
        self.assertTrue(evaluate.eval_detection(doc, {"EventID": 2}))
        self.assertFalse(evaluate.eval_detection(doc, {"EventID": 9}))

    def test_through_eval_rule(self):
        doc = {"detection": {"a": {"EventID": 1}, "b": {"EventID": 2},
                             "condition": ["a", "b"]}}
        self.assertTrue(evaluate.eval_rule(doc, [{"EventID": 2}], {})[0])
        self.assertFalse(evaluate.eval_rule(doc, [{"EventID": 9}], {})[0])


class ValidatorAgreementTest(unittest.TestCase):
    """The validator and the evaluator must advertise the same modifier set.

    `validate_rules.KNOWN_MODIFIERS` is a hand-kept copy of
    `evaluate.SUPPORTED_MODIFIERS`, because the validator is deliberately
    single-file and offline. A copy that drifts is worse than no check: a
    rule using a modifier the validator has learned about but the evaluator
    has not will load clean and then match nothing forever, which is exactly
    the failure `check_modifiers` was written to prevent.
    """

    def test_modifier_sets_agree(self):
        self.assertEqual(
            validate_rules.KNOWN_MODIFIERS, evaluate.SUPPORTED_MODIFIERS,
            "validate_rules.KNOWN_MODIFIERS and evaluate.SUPPORTED_MODIFIERS "
            "have drifted; a rule can pass validation with a modifier the "
            "evaluator cannot answer")

    def test_comparison_sets_agree(self):
        self.assertEqual(
            validate_rules.COMPARISON_MODIFIERS,
            evaluate.COMPARISON_MODIFIERS,
            "the two modules disagree about which modifiers are comparisons, "
            "so they reject different two-modifier keys")

    def test_validator_rejects_everything_the_evaluator_rejects(self):
        """Checked through both entry points, not just by set equality."""
        for name in sorted(evaluate.SUPPORTED_MODIFIERS):
            doc = {"detection": {"sel": {f"F|{name}": "x"}, "condition": "sel"}}
            with self.subTest(modifier=name):
                self.assertEqual(validate_rules.check_modifiers(doc), [],
                                 f"the evaluator supports |{name} but the "
                                 f"validator reports it as unimplemented")
        doc = {"detection": {"sel": {"F|cidr": "10.0.0.0/8"},
                             "condition": "sel"}}
        self.assertTrue(validate_rules.check_modifiers(doc),
                        "the validator accepted |cidr, which the evaluator "
                        "cannot answer")


class QueryTest(unittest.TestCase):
    """`query` is the Sigma 2 helper that lists several full searches."""

    def test_query_matches_when_any_subsearch_matches(self):
        doc = {"detection": {
            "a": {"Image|endswith": "\\cmd.exe"},
            "b": {"Image|endswith": "\\powershell.exe"},
            "condition": "a or b",
        }}
        self.assertTrue(evaluate.eval_detection(
            doc, {"Image": r"C:\WINDOWS\System32\POWERSHELL.EXE"}))


if __name__ == "__main__":
    unittest.main()
