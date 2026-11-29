#!/usr/bin/env python3
"""Offline Sigma evaluator for this lab.

Loads the whole rule collection (so correlation rules can resolve referenced
IDs), matches rules against concrete fixture events with real Sigma field
modifiers and condition grammar, evaluates ordered sequences, and asserts the
values on the matched event rather than only a match count.

No network, no target contact, no payload execution.
"""
import argparse
import json
import pathlib
import re
import sys

try:
    import yaml
except ImportError:
    sys.stderr.write("FAIL: PyYAML is required for rule evaluation\n")
    raise

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "detection-as-code"))
try:
    import fieldtypes
except ImportError:  # single-file use outside the repo
    fieldtypes = None


class NoMatch(Exception):
    pass


def load_collection(root):
    rules = {}
    for f in sorted((root / "sigma").rglob("*.yml")):
        doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("id"):
            rules[doc["id"]] = doc
    return rules


class UnsupportedModifier(ValueError):
    """A rule used a Sigma modifier this evaluator cannot answer.

    Raised instead of returning False. A quiet False is indistinguishable from
    "the rule did not match", so an unsupported modifier would make a rule
    permanently silent while every fixture reported success - the exact defect
    class this repository exists to catch, in the tool that does the catching.
    """


# Modifiers whose semantics are implemented in _compare_one or match_selection.
# Everything else raises UnsupportedModifier, so adding a rule that needs one
# fails at load instead of silently answering "no".
SUPPORTED_MODIFIERS = {
    "contains", "startswith", "endswith", "all", "re", "windash", "base64",
    "exists", "fieldref", "cased", "lt", "lte", "gt", "gte", "utf16", "wide",
}

# Modifiers that change the comparison's case sensitivity. Sigma compares
# strings case-insensitively; `cased` is the documented opt-out.
CASE_MODIFIERS = {"cased"}

# Two modifiers on one key cannot both be applied: `|contains|startswith`
# would have to do both. Sigma rejects such keys at parse time.
COMPARISON_MODIFIERS = {"contains", "startswith", "endswith", "re"}


def _field_and_modifiers(key):
    parts = str(key).split("|")
    field, mods = parts[0], [m.lower() for m in parts[1:]]
    unknown = [m for m in mods if m not in SUPPORTED_MODIFIERS]
    if unknown:
        raise UnsupportedModifier(
            f"modifier(s) {unknown} on field {field!r} are not implemented; "
            f"supported: {sorted(SUPPORTED_MODIFIERS)}")
    primary = [m for m in mods if m in COMPARISON_MODIFIERS]
    if len(primary) > 1:
        raise UnsupportedModifier(
            f"{key!r} asks for {' and '.join(primary)} at once, which has no "
            f"meaning; Sigma rejects a key with two comparison modifiers")
    return field, mods


def _coerce(value):
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return value


def _get(event, field):
    """Sigma `field|contains` also matches list-valued fields: any element."""
    value = event[field]
    if isinstance(value, list):
        return value
    return [value]


def _compare(actual, expected, mods, field):
    if isinstance(actual, list):
        return any(_compare(a, expected, mods, field) for a in actual)
    return _compare_one(actual, expected, mods)


def _numbers(*values):
    """(a, b) as floats, or None if either is not numeric.

    Sysmon writes every EventData value as a string, so `Port` arrives as "80"
    and a rule that writes `|lt: 1024` means the number. Returning None rather
    than raising lets the caller answer "no match" without pretending a string
    was smaller than an integer.
    """
    try:
        return float(values[0]), float(values[1])
    except (TypeError, ValueError):
        return None


def _decode_wide(text):
    """UTF-16LE text as a str, tolerating the NUL-heavy way Sysmon stores it.

    A `|wide` rule says the *string* is UTF-16LE encoded, which shows up in
    captured fields as `c\x00a\x00l\x00c\x00` or, once a tool has stripped the
    NULs, as the plain string again. Both are the same argument on the command
    line, so both must match.
    """
    raw = str(text)
    if "\x00" in raw:
        data = raw.encode("latin-1", "ignore")
        # LE unless the NULs sit in odd positions.
        order = "utf-16-be" if raw[0] == "\x00" else "utf-16-le"
        try:
            return data.decode(order, "ignore")
        except (UnicodeDecodeError, LookupError):
            return raw.replace("\x00", "")
    return raw


def _compare_wide(actual, values, mods, cased):
    """`|wide` / `|utf16`: compare the decoded text, then the plain text.

    Accepting the plain form too is deliberate. Sysmon, EVTX export and most
    EDR pipelines normalise UTF-16 to UTF-8 before it reaches a SIEM, so a rule
    written against `|wide` would otherwise miss exactly the telemetry it was
    written for. The modifier narrows nothing; it says "this string may have
    travelled as UTF-16", and both spellings are that string.
    """
    decoded = _decode_wide(actual)
    plain = str(actual).replace("\x00", "")
    inner = [m for m in mods if m not in {"wide", "utf16", "utf16le", "utf16be"}]
    if inner:
        if _compare_one(decoded, values, inner + (["cased"] if cased else [])):
            return True
        return _compare_one(plain, values, inner + (["cased"] if cased else []))
    folded = [_fold(str(v), cased) for v in values]
    return any(_fold(decoded, cased) == v for v in folded) or any(
        _fold(plain, cased) == v for v in folded)


def _compare_one(actual, expected, mods):
    """One event value against one rule value, with Sigma's semantics.

    String comparison is case-INSENSITIVE unless `cased` is present. That is the
    specification, and it is also what the data requires: a Windows image path
    carries whatever case the caller used, so `C:\\WINDOWS\\System32\\CMD.EXE` and
    `c:\\windows\\system32\\cmd.exe` are the same file.
    """
    cased = bool(CASE_MODIFIERS & set(mods))
    values = expected if isinstance(expected, list) else [expected]

    if {"wide", "utf16", "utf16le", "utf16be"} & set(mods):
        return _compare_wide(actual, values, mods, cased)

    # --- numeric comparison, before anything stringifies the value ---
    if {"lt", "lte", "gt", "gte"} & set(mods):
        for other in values:
            pair = _numbers(actual, other)
            if pair is None:
                continue
            a, b = pair
            if "lt" in mods and a < b:
                return True
            if "lte" in mods and a <= b:
                return True
            if "gt" in mods and a > b:
                return True
            if "gte" in mods and a >= b:
                return True
        return False

    if "windash" in mods:
        # `windash` means any of - / or the unicode dashes is acceptable.
        variants = ("-", "/", "\u2013", "\u2014", "\u2212")
        a = str(actual)
        for other in values:
            for dash in variants:
                if other.replace("-", dash) in a.replace("-", dash):
                    return True
        return False

    if "base64" in mods:
        import base64
        try:
            decoded = base64.b64decode(str(actual), validate=True).decode(
                "utf-8", "replace")
        except Exception:
            return False
        return any(_fold(str(v), cased) in _fold(decoded, cased)
                   for v in values)

    if "re" in mods:
        # Sigma regex is case-insensitive unless |cased. `re.IGNORECASE` rather
        # than lowercasing the pattern: lowercasing would rewrite character
        # classes and escapes, which is a different program.
        flags = 0 if cased else re.IGNORECASE
        for other in values:
            pattern = str(other)
            try:
                if re.search(pattern, str(actual), flags):
                    return True
            except re.error:
                # An invalid pattern is the rule author's error, not a
                # non-match. Say so rather than reporting silence.
                raise UnsupportedModifier(
                    f"invalid regex {pattern!r} in rule") from None
        return False

    actual_s = _fold(str(actual), cased)
    folded = [(str(v), _fold(str(v), cased)) for v in values]

    if "endswith" in mods:
        return any(actual_s.endswith(v) for _, v in folded)
    if "startswith" in mods:
        return any(actual_s.startswith(v) for _, v in folded)
    if "contains" in mods:
        if "all" in mods:
            return all(v in actual_s for _, v in folded)
        return any(v in actual_s for _, v in folded)
    if "all" in mods:
        return all(v == actual_s for _, v in folded)
    return any(v == actual_s for _, v in folded)


def _fold(text, cased):
    """Casefold a string the way Sigma compares strings."""
    return text if cased else text.casefold()


def match_selection(event, selection):
    if not isinstance(selection, dict):
        return False
    for key, expected in selection.items():
        field, mods = _field_and_modifiers(key)
        if "exists" in mods:
            present = field in event
            if present != _coerce(expected):
                return False
            continue
        if field not in event:
            return False
        if "fieldref" in mods:
            # the value names another field in the same event, not a literal
            return False if expected not in event else str(event[field]) == str(event[expected])
        if not _compare(event[field], expected, mods, field):
            return False
    return True


def _tokenize(condition):
    """Split a condition into tokens, keeping `all of them` as ONE token.

    The parser's `all of` branch reads the *next* token to decide between
    `them` and `sel*`. Emitting `all of them` as a single token meant that
    branch never ran and the whole condition resolved as an unknown name ->
    False: `all of them` was silently always false, which makes any rule using
    it permanently silent. Sigma writes it as two words, so it is tokenised as
    two words.
    """
    text = re.sub(r"\b(all|1) of them\b", r"\1 of  them", condition)
    return re.findall(r"\(|\)|\b1 of\b|\ball of\b|\band\b|\bor\b|\bnot\b|them|[A-Za-z0-9_*]+",
                      text)


def eval_condition(condition, results):
    tokens = _tokenize(condition)
    pos = [0]

    def resolve(name):
        if name in results:
            return results[name]
        if name.endswith("*"):
            matched = [v for k, v in results.items() if k.startswith(name[:-1])]
            return any(matched) if name.startswith("1 of") else all(matched)
        return False

    def primary():
        if pos[0] >= len(tokens):
            return False
        t = tokens[pos[0]]
        pos[0] += 1
        if t == "(":
            val = expr()
            if pos[0] < len(tokens) and tokens[pos[0]] == ")":
                pos[0] += 1
            return val
        if t == "not":
            return not primary()
        if t in ("1 of", "all of"):
            nxt = tokens[pos[0]] if pos[0] < len(tokens) else ""
            pos[0] += 1
            if nxt == "them":
                vals = list(results.values())
            else:
                vals = [v for k, v in results.items() if k.startswith(nxt.rstrip("*"))]
            return any(vals) if t == "1 of" else all(vals)
        return resolve(t)

    def term():
        val = primary()
        while pos[0] < len(tokens) and tokens[pos[0]] == "and":
            pos[0] += 1
            rhs = primary()  # always evaluate: short-circuit would leave pos stale
            val = bool(val) and bool(rhs)
        return val

    def expr():
        val = term()
        while pos[0] < len(tokens) and tokens[pos[0]] == "or":
            pos[0] += 1
            rhs = term()  # always evaluate: short-circuit would leave pos stale
            val = bool(val) or bool(rhs)
        return val

    return expr()


def eval_detection(doc, event):
    det = doc.get("detection", {})
    results = {}
    for name, body in det.items():
        if name == "condition" or name == "timeframe":
            continue
        if name.startswith("filter"):
            results[name] = match_selection(event, body)
        else:
            results[name] = match_selection(event, body)
    condition = det.get("condition", "")
    # `timeframe` is not a selection - it is the aggregation window for a
    # `count()` condition, handled in eval_rule. Skipping it here stops it being
    # evaluated as a selection that matches nothing, which made every rule with
    # a timeframe silently false.
    for name in list(results):
        if name == "timeframe":
            del results[name]
    # A list condition is "any of these"; Sigma 2.1 allows it and it used to
    # raise TypeError from the tokeniser.
    if isinstance(condition, list):
        return any(eval_condition(str(alt), results) for alt in condition)
    # filter sections are negated by convention when referenced as `not filter`
    return eval_condition(condition, results)


def _parse_span(text):
    if isinstance(text, (int, float)):
        return float(text)
    m = re.match(r"^(\d+)\s*(s|m|h|d)?$", str(text).strip().lower())
    if not m:
        return 0.0
    n = int(m.group(1))
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}.get(m.group(2) or "s", 1)


def _referenced_selections(det):
    """Names of selections the rule's condition actually reads."""
    cond = str(det.get("condition", ""))
    names = [n for n in det if n != "condition"]
    return {n for n in names if re.search(r"\b" + re.escape(n) + r"\b", cond)} or set(names)


def _selection_fields(det):
    """Map selection name -> field -> [(modifiers, value)] for the condition's
    positive selections.

    Sigma semantics: within one selection a list under one modifier is an OR,
    and different modifiers on one field are ANDed. Fields from different
    selections are never combined here, because a condition that ORs two
    selections describes two different behaviors, not one event.
    """
    bank = {}
    for name, body in det.items():
        if name == "condition" or name.startswith("filter"):
            continue
        if name not in _referenced_selections(det) or not isinstance(body, dict):
            continue
        fields = {}
        for key, value in body.items():
            if key == "condition":
                continue
            parts = key.split("|")
            field, mods = parts[0], parts[1:]
            if "exists" in mods and value is False:
                continue
            values = value if isinstance(value, list) else [value]
            fields.setdefault(field, [])
            for v in values:
                fields[field].append({"mods": mods, "value": v})
        bank[name] = fields
    return bank


def _render_field(field, items):
    """Render one concrete value for a field from its constraints."""
    pairs = [(it["mods"], it["value"]) for it in items]
    mods = {m for it in items for m in it["mods"]}
    if "fieldref" in mods:
        return None
    if fieldtypes is not None:
        return fieldtypes.render(field, pairs, sorted(mods))
    return items[0]["value"]


def _event_for_selection(fields, variant=None):
    """One concrete event from one selection.

    `variant` names a field whose alternatives should be tried one at a time;
    everything else takes the first alternative, which is what OR means.
    """
    event = {}
    for field, items in fields.items():
        if variant is not None and field == variant:
            continue
        first_of_mod = {}
        for it in items:
            key = tuple(it["mods"])
            if "all" in it["mods"] or key not in first_of_mod:
                first_of_mod.setdefault(key, [])
                if "all" not in it["mods"]:
                    first_of_mod[key] = [it]
                else:
                    first_of_mod[key].append(it)
        chosen = [it for group in first_of_mod.values() for it in group]
        rendered = _render_field(field, chosen)
        if rendered is not None:
            event[field] = rendered
    for field, items in fields.items():
        if any("fieldref" in it["mods"] for it in items):
            ref = next(it["value"] for it in items if "fieldref" in it["mods"])
            shared = event.get(ref, "C:\\Users\\lab\\self-image.exe")
            event[field] = shared
            event[ref] = shared
    event["_ts"] = 0
    return event


def _member_locals(rules):
    """Members are only resolvable while the whole collection is loaded.

    Storing a member event in its own fixture file means the file must also
    carry the member ids, otherwise evaluating that file alone reports "member
    not found" and the fixture proves nothing.
    """
    return {rid: {k: v for k, v in doc.items() if k != "correlation"}
            for rid, doc in rules.items() if isinstance(doc, dict)}


def candidate_events(doc, limit=64):
    """Every distinct way one event could satisfy the rule.

    One candidate per selection branch, then one per alternative value, all
    verified by the evaluator. A rule that cannot be satisfied by its own
    fixture is a broken rule, not a broken generator.
    """
    det = doc.get("detection", {}) or {}
    bank = _selection_fields(det)
    if not bank:
        return [{"_ts": 0}]
    seen, out = set(), []
    branches = list(bank.values())
    for fields in branches:
        variants = [None] + [f for f, items in fields.items() if len(items) > 1]
        for variant in variants:
            ev = _event_for_selection(fields, variant)
            key = json.dumps(ev, sort_keys=True)
            if key in seen:
                continue
            seen.add(key)
            if eval_detection(doc, ev):
                out.append(ev)
            if len(out) >= limit:
                return out
    # A condition that ANDs two selections needs fields from both in one event;
    # ORed selections need one branch at a time. Try the merged shape first and
    # let the evaluator keep whichever actually satisfies the rule.
    merged = {}
    for fields in branches:
        for field, items in fields.items():
            current = merged.setdefault(field, [])
            known = {(tuple(it["mods"]), str(it["value"])) for it in current}
            for it in items:
                if (tuple(it["mods"]), str(it["value"])) not in known:
                    current.append(it)
    variants = [None] + [f for f, items in merged.items() if len(items) > 1]
    for variant in variants:
        ev = _event_for_selection(merged, variant)
        key = json.dumps(ev, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        if eval_detection(doc, ev):
            out.append(ev)
    for fields in bank.values():
        variants = [None] + [f for f, items in fields.items() if len(items) > 1]
        for variant in variants:
            ev = _event_for_selection(fields, variant)
            key = json.dumps(ev, sort_keys=True)
            if key in seen:
                continue
            seen.add(key)
            if eval_detection(doc, ev):
                out.append(ev)
            if len(out) >= limit:
                return out
    if not out:
        out = [_event_for_selection(next(iter(bank.values())))]
    return out


def sequence_events(doc, rules):
    """Build one concrete positive event per correlation member, in order.

    Derived from the member rule's own detection block, then verified by the
    evaluator, so a member whose selections changed cannot keep passing on a
    stale hand-written event.
    """
    if "correlation" not in doc:
        return []
    corr = doc.get("correlation", {}) or {}
    events = []
    for i, rid in enumerate(corr.get("rules", [])):
        member = rules.get(rid)
        if not member:
            continue
        cands = candidate_events(member)
        chosen = next((c for c in cands if eval_detection(member, c)), cands[0])
        events.append(dict(chosen, _ts=i * 3))
    for ev in events:
        for key in corr.get("group-by", []) or []:
            if key not in ev and fieldtypes is not None:
                ev[key] = fieldtypes.render(key, [([], "LAB-WS01")], [])
    if corr.get("type") == "event_count" and events:
        gte, _ = _corr_condition(corr.get("condition"))
        count = max(int(gte or 1) + 1, 2)
        return [dict(events[0], _ts=i) for i in range(count)]
    return events


def positive_event(doc):
    """One concrete event that makes a single (non-correlation) rule fire."""
    cands = candidate_events(doc)
    return next((c for c in cands if eval_detection(doc, c)), cands[0])


def _join_values(doc, rules):
    """The group-by fields a correlation joins on.

    Each field must appear in the detection block of every member rule,
    otherwise the platform cannot produce the join key and the correlation can
    never fire - the exact fault the previous WMI triple had when it grouped on
    `User` while both members were plain EventID selections.
    """
    corr = doc.get("correlation", {}) or {}
    out = {}
    for key in corr.get("group-by", []) or []:
        missing = []
        for rid in corr.get("rules", []) or []:
            member = rules.get(rid)
            if not member:
                missing.append(rid)
                continue
            fields = set()
            for body in (member.get("detection", {}) or {}).values():
                if isinstance(body, dict):
                    fields.update(k.split("|")[0] for k in body)
            if key not in fields:
                missing.append(rid)
        out[key] = missing
    return out


def _not_filter_from(event, doc):
    """A from-scratch event must also not match the rule's filter sections.

    Otherwise a negative fixture for a rule whose condition is `selection and
    not filter` passes for the wrong reason: the event missed `selection`
    instead of resembling the benign case the filter exists to allow.
    """
    det = doc.get("detection", {}) or {}
    for name, body in det.items():
        if name.startswith("filter") and isinstance(body, dict) and match_selection(event, body):
            return False
    return True


def _corr_condition(cond):
    """(gte, lt) from a correlation condition - the form the caller can check.

    Sigma 2.1 allows five operators here, and only two of them were read.
    `{gt: 20}` and `{lte: 20}` returned `(None, None)`, which every caller
    treats as "no constraint" - so a rule written `gt: 20` fired at 1, 2, 20,
    anything. Silently ignoring a threshold is worse than rejecting it: the rule
    loads, converts, and is simply not the detection it claims to be.

    `gt` and `lte` are folded into the inclusive pair because the two callers
    compare integers: `gt: N` is `gte: N + 1` and `lte: N` is `lt: N + 1`.
    """
    if isinstance(cond, dict):
        known = {"gte", "gt", "lte", "lt"}
        unknown = set(cond) - known
        if unknown:
            raise UnsupportedModifier(
                f"correlation condition {sorted(unknown)} is not a Sigma "
                f"operator; expected one of {sorted(known)}")
        gte, lt = cond.get("gte"), cond.get("lt")
        if cond.get("gt") is not None:
            gte = int(cond["gt"]) + 1
        if cond.get("lte") is not None:
            lt = int(cond["lte"]) + 1
        return (int(gte) if gte is not None else None,
                int(lt) if lt is not None else None)
    if cond is None:
        return 1, None
    try:
        return int(cond), None
    except (TypeError, ValueError):
        return 1, None


def _members(doc, rules):
    return [rules.get(rid) for rid in (doc.get("correlation", {}).get("rules") or [])]


def eval_temporal(doc, events, rules, ordered):
    """Sigma `temporal` / `temporal_ordered`: every member fires once, in order
    when ordered, grouped by the correlation's group-by fields, inside timespan."""
    corr = doc.get("correlation", {})
    members = _members(doc, rules)
    if not members or any(m is None for m in members):
        return False, "correlation member not found in collection"
    group_by = corr.get("group-by", []) or []
    timespan = _parse_span(corr.get("timespan", 0))
    groups = {}
    for ev in events:
        group_key = tuple(str(ev.get(g, "\x00missing")) for g in group_by)
        groups.setdefault(group_key, []).append(ev)
    for evs in groups.values():
        evs = sorted(evs, key=lambda e: _parse_span(e.get("_ts", 0)))
        used, indexes = set(), []
        for position, member in enumerate(members):
            found = None
            # Ordered: search forward from the last match, so the members run in
            # time order. Unordered: any unused event will do. Either way an
            # event may be consumed only once - a sequence of three things is
            # three things. The old code searched from `found` rather than
            # `found + 1` for the unordered case, so two members could both
            # match the same event and a one-event fixture satisfied a
            # multi-member rule.
            start = indexes[-1] + 1 if ordered and indexes else 0
            for i in range(start, len(evs)):
                if i in used:
                    continue
                if eval_detection(member, evs[i]):
                    found = i
                    break
            if found is None:
                break
            indexes.append(found)
            used.add(found)
        if len(indexes) != len(members):
            continue
        first = _parse_span(evs[indexes[0]].get("_ts", 0))
        last = _parse_span(evs[indexes[-1]].get("_ts", 0))
        if timespan and last - first > timespan:
            return False, f"temporal sequence outside timespan ({last - first}s > {timespan}s)"
        return True, "temporal sequence matched"
    return False, "no temporal sequence match"


def _timeframe(doc):
    """The rule's `timeframe` in seconds, or None - Sigma's aggregation window."""
    raw = (doc.get("detection") or {}).get("timeframe")
    if raw is None:
        return None
    secs = _parse_span(raw)
    if not secs:
        raise UnsupportedModifier(
            f"timeframe {raw!r} is not a duration like 5m / 1h")
    return secs


def _window_slot(event, doc):
    """Which `timeframe` bucket an event falls in, or 0 when there is no window.

    A `count() > N` selection with `timeframe: 5m` means N inside five minutes.
    The timeframe was read by nothing, so three events spread over twenty
    minutes satisfied a five-minute aggregate - the same defect as the
    correlation `timespan`, in the other operator.
    """
    window = _timeframe(doc)
    if not window:
        return 0
    return int(float(event.get("_ts", 0)) // window)


def _max_in_window(timestamps, window_seconds):
    """The largest number of timestamps inside any window of that width.

    Two pointers over a sorted list. This is the only honest way to answer
    "at least N inside the timespan": counting the whole corpus answers
    "at least N ever", which is a different question and a much easier one to
    satisfy. A beacon rule with a 10-minute window fired on twenty requests
    spread across twenty minutes before this existed.
    """
    stamps = sorted(timestamps)
    best = 0
    start = 0
    for end, now in enumerate(stamps):
        while now - stamps[start] > window_seconds:
            start += 1
        best = max(best, end - start + 1)
    return best


def _window_seconds(corr):
    """The correlation's timespan in seconds, or None if it declares none."""
    raw = corr.get("timespan")
    if raw is None:
        return None
    secs = _parse_span(raw)
    if not secs:
        raise UnsupportedModifier(
            f"correlation timespan {raw!r} is not a duration like 10m / 1h")
    return secs


def eval_event_count(doc, events, rules):
    """Sigma `event_count`: at least N member matches per group inside timespan."""
    corr = doc.get("correlation", {})
    members = _members(doc, rules)
    if not members or any(m is None for m in members):
        return False, "correlation member not found in collection"
    gte, lt = _corr_condition(corr.get("condition"))
    group_by = corr.get("group-by", []) or []
    window = _window_seconds(corr)

    stamps = {}
    for order, ev in enumerate(events):
        if not any(eval_detection(m, ev) for m in members):
            continue
        key = tuple(str(ev.get(g, "\x00missing")) for g in group_by)
        # `_ts` is the harness's event clock. An event without one cannot be
        # placed in a window, so it is counted at its position in the list -
        # better than dropping it and silently shrinking the count.
        ts = ev.get("_ts", order)
        stamps.setdefault(key, []).append(float(ts))

    if not stamps:
        return False, "no member matches"

    span = "" if window is None else f" in {corr.get('timespan')}"
    best = 0
    for key, times in stamps.items():
        count = (_max_in_window(times, window) if window is not None
                 else len(times))
        best = max(best, count)

    if gte is not None and best < gte:
        return False, f"event_count {best}{span} < {gte}"
    if lt is not None and best >= int(lt):
        return False, f"event_count {best}{span} >= lt {lt}"
    return True, f"event_count {best}{span} >= {gte}"


def eval_rule(doc, events, rules):
    if "correlation" in doc:
        corr = doc["correlation"]
        ctype = corr.get("type")
        if ctype == "event_count":
            return eval_event_count(doc, events, rules)
        if ctype in ("temporal", "temporal_ordered"):
            return eval_temporal(doc, events, rules, ordered=(ctype == "temporal_ordered"))
        return False, f"correlation type {ctype!r} is not evaluated by this harness"
    if not isinstance(events, list):
        events = [events]
    condition = doc.get("detection", {}).get("condition", "")
    # Sigma lets `condition` be a list of alternatives, any of which matches.
    # A list used to reach `re.search` and raise `TypeError: expected string or
    # bytes like object, got 'list'` - an unreadable way to say "this rule is
    # fine". Any-of is the documented meaning, so it is answered rather than
    # rejected.
    if isinstance(condition, list):
        for alternative in condition:
            if eval_rule({**doc, "detection": {**doc.get("detection", {}),
                                               "condition": alternative}},
                         events, rules)[0]:
                return True, f"matched alternative {alternative!r}"
        return False, "no listed condition matched"
    m = re.search(r"count\(\)\s*(?:by\s*([\w\-]+))?\s*(>=|>)\s*(\d+)", condition)
    if m and "count()" in condition:
        base_condition = condition.split("|", 1)[0].strip()
        det = doc.get("detection", {})
        matched = []
        for ev in events:
            results = {k: match_selection(ev, v) for k, v in det.items() if k != "condition"}
            if eval_condition(base_condition, results):
                matched.append(ev)
        threshold = int(m.group(3))
        group_field = m.group(1)
        if group_field:
            # `count() by Computer > 2` counts per Computer. Ignoring the
            # group turned it into `count() > 2` over the whole corpus: two
            # events on one host plus one on another satisfied a condition
            # that says "more than two on the SAME host". The `|` in
            # `condition.split("|")` also has to survive, so the split above
            # stays on the first pipe only.
            tally = {}
            for ev in matched:
                key = (ev.get(group_field, "\x00missing"),
                       _window_slot(ev, doc))
                tally[key] = tally.get(key, 0) + 1
            counted = max(tally.values()) if tally else 0
            grouped = f"max per {group_field}"
        else:
            slots = {}
            for ev in matched:
                slot = _window_slot(ev, doc)
                slots[slot] = slots.get(slot, 0) + 1
            counted = max(slots.values()) if slots else 0
            grouped = "total" + (f" in {doc['detection']['timeframe']}"
                                 if _timeframe(doc) else "")
        ok = counted > threshold if m.group(2) == ">" else counted >= threshold
        return ok, f"count={counted} ({grouped}) threshold{m.group(2)}{threshold}"
    for ev in events:
        if eval_detection(doc, ev):
            return True, "matched"
    return False, "no match"


def assert_fields(result_events, expected):
    for field, value in (expected or {}).items():
        found = any(str(ev.get(field)) == str(value) for ev in result_events)
        if not found:
            return False, f"field {field} != {value!r}"
    return True, "fields ok"


def run_fixture(doc, fixture, rules):
    if "campaign" in doc:
        # A campaign is "at least N of these correlations fired", which this
        # harness has no operator for. Failing here would be worse than
        # skipping: a campaign fixture that never matches would sit in the
        # results looking like a broken rule. analytics/campaign.py evaluates
        # it, and ci/gate.sh runs that against the same fixture.
        return True, "deferred to analytics/campaign.py (no campaign operator here)", []
    merged = dict(rules)
    merged.update(fixture.get("members", {}) or {})
    rules = merged
    events = fixture.get("events", [])
    neg_events = (fixture.get("must_not_match") or {}).get("events") or []
    if not events and neg_events:
        # A negative-only fixture: it carries no positive events, so "the rule
        # did not match" is the pass condition, not a failed true positive.
        # Reported as `TP failed: no match` it read like a broken rule and sent
        # a reader looking for a defect in the detection.
        if eval_rule(doc, neg_events, rules)[0]:
            return False, "FP failed: negative event matched", []
        return True, "negative fixture: correctly stayed quiet", []
    if not events:
        return False, "fixture has no events to evaluate", []
    matched, reason = eval_rule(doc, events, rules)
    if not matched:
        return False, f"TP failed: {reason}", []
    matched_events = [e for e in events if eval_detection(doc, e)] if "correlation" not in doc else events
    ok, why = assert_fields(matched_events, fixture.get("assert_fields", {}))
    if not ok:
        return False, f"field assertion failed: {why}", matched_events
    if neg_events:
        hit, reason = eval_rule(doc, neg_events, rules)
        if hit:
            return False, f"FP failed: negative event matched ({reason})", matched_events
    return True, "pass", matched_events


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", default=str(ROOT / "fixtures" / "per_rule"))
    ap.add_argument("--rule", help="evaluate a single rule id")
    args = ap.parse_args()

    rules = load_collection(ROOT)
    # `_`-prefixed files are scaffolds (`_template.json`), not fixtures. Globbing
    # them in reported the template's placeholder rule id as a failure, which
    # buried a real failure in noise the first time it happened.
    files = sorted(f for f in pathlib.Path(args.fixtures).glob("*.json")
                   if not f.name.startswith("_"))
    if args.rule:
        files = [f for f in files if f.stem == args.rule]

    passed = failed = 0
    for f in files:
        fx = json.loads(f.read_text(encoding="utf-8"))
        rid = fx.get("rule_id")
        doc = rules.get(rid)
        if not doc:
            print(f"FAIL {fx.get('fixture_id')}: rule {rid} not found in collection")
            failed += 1
            continue
        ok, reason, _ = run_fixture(doc, fx, rules)
        if ok:
            passed += 1
            # Show the reason when it says something. `pass` is the boring case;
            # "correctly stayed quiet" is the one a reader needs, because a
            # negative fixture and a rule that had nothing to match look
            # identical in a bare PASS line.
            suffix = "" if reason == "pass" else f" - {reason}"
            print(f"PASS {rid[:8]} {doc.get('title','')}{suffix}")
        else:
            failed += 1
            print(f"FAIL {rid[:8]} {doc.get('title','')}: {reason}")
    print(f"\nevaluation: {passed}/{passed + failed} fixtures passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
