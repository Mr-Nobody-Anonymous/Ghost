"""A second implementation of a detection must not drift from the first.

`sigma/network/suricata_xid_xseq.rules` implements the same detection as
`sigma/beacon_custom_headers.yml`: the custom `X-Id`/`X-Seq` header pair and the
`/poll?id=&seq=` shape. Nothing connected them. The Sigma rule is evaluated
against fixtures on every gate run; the Suricata signatures are only parsed for
syntax by `pipeline/lint_suricata.py`. Renaming a header in the `.rules` file
left every check green, so a sensor and a SIEM would quietly disagree about
what the same detection is.

This file makes the relation explicit and machine-checked. The Sigma rule names
the signature file, the sids and the tokens it depends on; the signature file
names the rule. Both directions are required, so neither can be edited alone.
"""
import pathlib
import re
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent


def rules_declaring_signatures():
    """[(rule path, network_signatures block)] for rules that ship signatures."""
    out = []
    for path in sorted((ROOT / "sigma").rglob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and "network_signatures" in doc:
            out.append((path, doc))
    return out


def signature_files():
    return sorted((ROOT / "sigma").rglob("*.rules"))


class SuricataParityTest(unittest.TestCase):
    def test_every_signature_file_is_claimed_by_exactly_one_rule(self):
        """An unclaimed signature is an orphan: nothing evaluates it."""
        claimed = {d["network_signatures"]["file"]
                   for _, d in rules_declaring_signatures()}
        for path in signature_files():
            rel = path.relative_to(ROOT).as_posix()
            with self.subTest(file=rel):
                self.assertIn(rel, claimed,
                              f"{rel} is not named by any rule's "
                              f"`network_signatures`; nothing checks it against "
                              f"the detection it implements")

    def test_declared_file_exists_and_sids_are_the_ones_present(self):
        for path, doc in rules_declaring_signatures():
            block = doc["network_signatures"]
            target = ROOT / block["file"]
            with self.subTest(rule=path.name):
                self.assertTrue(target.is_file(), f"{block['file']} is gone")
                text = target.read_text(encoding="utf-8")
                present = [int(s) for s in re.findall(r"\bsid:(\d+)\s*;", text)]
                self.assertEqual(sorted(present), sorted(block["sids"]),
                                 f"{path.name} declares sids {block['sids']} but "
                                 f"{block['file']} carries {present}")

    def matched_tokens(self, text):
        """The strings a signature actually matches on, not the ones it mentions.

        Kept deliberately narrow: only the arguments of `content:` and `pcre:`.
        The first version of this check searched the whole rule body and was
        satisfied by `msg:"C2 beacon - X-Id and X-Seq header pair"` - so
        renaming the matched header to `X-Trace` while leaving the human-readable
        description alone passed. That is this repository's recurring failure
        mode in miniature: a claim in prose standing in for the thing itself.
        """
        body = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#"))
        out = []
        for m in re.finditer(r'(?:content|pcre)\s*:\s*"([^"]*)"', body):
            # A content string can be `X-Id|3a 20|` (text then a byte) or
            # `Content-Type|3a 20|application/octet-stream` (text, a byte, then
            # more text), so drop the hex groups rather than taking one side.
            # The group must be closed by a trailing pipe: `|a` in
            # `application` is hex-shaped but is not a byte escape.
            out.append(re.sub(r"\|[0-9a-fA-F ]+\|", "", m.group(1)))
        return out

    def test_the_token_list_cannot_be_emptied(self):
        """Removing a declaration removes the requirement, so require substance.

        Deleting `tokens: [/poll]` makes the parity check pass by asking for
        less - the one mutation above that cannot fail on its own. A signature
        that matches nothing meaningful is not a weaker check, it is the
        absence of one.
        """
        for path, doc in rules_declaring_signatures():
            block = doc["network_signatures"]
            with self.subTest(rule=path.name):
                self.assertGreaterEqual(
                    len(block.get("tokens") or []), 4,
                    f"{path.name} declares only {block.get('tokens')}; a "
                    f"signature sharing fewer than four literals with the rule "
                    f"is not implementing it")
                self.assertTrue(block.get("sids"),
                                f"{path.name} declares no sids")

    def test_every_declared_token_is_matched_by_a_signature(self):
        """The tokens are the parts the two implementations must share.

        A token is the literal text a signature matches on - `X-Id`, `/poll`,
        `Mozilla/5.0`. If the Sigma rule stops selecting on one, or the
        signature stops matching it, this fires with the token named.
        """
        for path, doc in rules_declaring_signatures():
            block = doc["network_signatures"]
            text = (ROOT / block["file"]).read_text(encoding="utf-8")
            matched = self.matched_tokens(text)
            for token in block["tokens"]:
                with self.subTest(rule=path.name, token=token):
                    self.assertTrue(
                        any(token in m for m in matched),
                        f"{block['file']} no longer matches {token!r}, which "
                        f"{path.name} depends on; it appears only in prose"
                        if token in text else
                        f"{block['file']} does not mention {token!r} at all")

    def test_signature_file_names_a_rule_that_names_it(self):
        """The reverse link: no editing one side alone."""
        for path in signature_files():
            rel = path.relative_to(ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            m = re.search(r"^#\s*sigma_rule:\s*(\S+)", text, re.M)
            with self.subTest(file=rel):
                self.assertIsNotNone(m, f"{rel} does not declare `# sigma_rule:`")
                rid = m.group(1)
                owners = [p for p, d in rules_declaring_signatures()
                          if d.get("id") == rid]
                self.assertTrue(owners, f"{rel} names rule {rid}, which does "
                                        f"not exist or does not declare signatures")
                for owner in owners:
                    self.assertEqual(owner.relative_to(ROOT).as_posix(),
                                     re.search(r"^#\s*sigma_file:\s*(\S+)", text,
                                               re.M).group(1),
                                     f"{rel} and {owner.name} disagree about "
                                     f"which file implements which rule")
                    self.assertEqual(owner.name, pathlib.PurePosixPath(
                        re.search(r"^#\s*sigma_file:\s*(\S+)", text, re.M)
                        .group(1)).name, "sigma_file names the wrong file")

    def test_reverse_link_points_back_at_this_file(self):
        for path, doc in rules_declaring_signatures():
            target = ROOT / doc["network_signatures"]["file"]
            text = target.read_text(encoding="utf-8")
            with self.subTest(rule=path.name):
                self.assertIn(f"# sigma_rule: {doc['id']}", text,
                              f"{path.name} claims {target.name} but the file "
                              f"does not name this rule")


if __name__ == "__main__":
    unittest.main()
