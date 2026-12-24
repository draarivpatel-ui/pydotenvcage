"""Regression fixtures for Unicode and line-ending attacks.

Characters are written as escapes, because an invisible one in this file would
hide the point of its fixture. All values are generic.
"""
from __future__ import annotations

import unittest

from helpers import expect_parse_code
from pydotenvcage import DotenvCageError, parse_dotenv, safe_load, scan_dotenv
from pydotenvcage.constants import BIDI_CODEPOINTS, ZERO_WIDTH_CODEPOINTS

RLO = "\u202e"
ZWSP = "\u200b"

# One template for each place in a file where a character can hide.
PLACES = {
    "start of key": "%sAPP_MODE=on",
    "inside key": "APP%s_MODE=on",
    "before equals": "APP_MODE%s=on",
    "unquoted value": "APP_MODE=o%sn",
    "single-quoted value": "APP_MODE='o%sn'",
    "double-quoted value": 'APP_MODE="o%sn"',
    "after closing quote": 'APP_MODE="on"%s',
    "comment line": "# note%s\nAPP_MODE=on",
    "trailing comment": "APP_MODE=on # note%s",
}

# Each key looks like APP_MODE, or folds to an ASCII key under Unicode rules.
SPOOFED_KEYS = {
    "Cyrillic A": "\u0410PP_MODE",
    "Greek capital rho": "A\u03a1P_MODE",
    "fullwidth letter": "\uff21PP_MODE",
    "fullwidth low line": "APP\uff3fMODE",
    "combining accent": "A\u0301PP_MODE",
    "no-break space": "APP_MODE\u00a0",
    "Hangul filler": "APP_MODE\u3164",
    "long s": "APP_\u017fET",
    "Kelvin sign": "APP_\u212aEY",
    "fullwidth digit": "APP_\uff11",
}


def codes(text, **options):
    return [finding.code for finding in scan_dotenv(text, expand=False, **options).findings]


class HiddenCharacterTests(unittest.TestCase):
    def test_bidi_controls_are_rejected_in_every_place(self):
        for codepoint in sorted(BIDI_CODEPOINTS):
            for place, template in PLACES.items():
                with self.subTest(codepoint=hex(codepoint), place=place):
                    expect_parse_code(self, template % chr(codepoint), "BIDI_CONTROL", expand=False)

    def test_zero_width_characters_are_rejected_in_every_place(self):
        for codepoint in sorted(ZERO_WIDTH_CODEPOINTS):
            for place, template in PLACES.items():
                with self.subTest(codepoint=hex(codepoint), place=place):
                    # One byte order mark at the start of the file is allowed.
                    options = {"allow_bom": False} if codepoint == 0xFEFF else {}
                    expect_parse_code(self, template % chr(codepoint), "UNICODE_SMUGGLING", expand=False, **options)

    def test_balanced_bidi_isolates_are_rejected(self):
        expect_parse_code(self, "A=1 # \u2067note\u2069", "BIDI_CONTROL", expand=False)

    def test_text_hidden_in_tag_characters_is_rejected(self):
        hidden = "".join(chr(0xE0000 + ord(ch)) for ch in "hidden")
        expect_parse_code(self, "A=visible" + hidden, "UNICODE_SMUGGLING", expand=False)

    def test_byte_order_mark_is_allowed_only_once_and_first(self):
        self.assertEqual(parse_dotenv("\ufeffA=1", expand=False).values, {"A": "1"})
        for text in ("\ufeff\ufeffA=1", "A=1\n\ufeffB=2", "\n\ufeffA=1"):
            with self.subTest(text=ascii(text)):
                expect_parse_code(self, text, "UNICODE_SMUGGLING", expand=False)

    def test_bytes_and_text_are_treated_alike(self):
        for character, code in ((RLO, "BIDI_CONTROL"), (ZWSP, "UNICODE_SMUGGLING")):
            for template in PLACES.values():
                expect_parse_code(self, (template % character).encode("utf-8"), code, expand=False)

    def test_visible_unicode_is_accepted(self):
        for value in ("caf\u00e9", "cafe\u0301", "\u0645\u0631\u062d\u0628\u0627", "\u05e9\u05dc\u05d5\u05dd", "\u65e5\u672c\u8a9e", "\U0001f600"):
            with self.subTest(value=ascii(value)):
                self.assertEqual(parse_dotenv("A=" + value + " # " + value, expand=False).values, {"A": value})


class KeySpoofingTests(unittest.TestCase):
    def test_lookalike_keys_are_rejected(self):
        for name, key in SPOOFED_KEYS.items():
            with self.subTest(name=name):
                scanned = scan_dotenv(key + "=on", expand=False)
                self.assertIn("INVALID_LINE", [finding.code for finding in scanned.findings])
                self.assertEqual(dict(scanned.values), {})

    def test_spoofed_key_does_not_replace_the_real_one(self):
        spoofed = list(SPOOFED_KEYS.values()) + ["APP" + ZWSP + "_MODE", RLO + "APP_MODE"]
        for key in spoofed:
            for text in ("APP_MODE=real\n" + key + "=fake", key + "=fake\nAPP_MODE=real"):
                with self.subTest(text=ascii(text)):
                    self.assertEqual(dict(scan_dotenv(text, expand=False).values), {"APP_MODE": "real"})

    def test_hidden_character_does_not_hide_a_runtime_key(self):
        for text in ("LD_" + ZWSP + "PRELOAD=x", "NODE" + RLO + "_OPTIONS=x"):
            with self.subTest(text=ascii(text)):
                self.assertEqual(dict(scan_dotenv(text, expand=False).values), {})

    def test_lookalike_separators_are_not_an_assignment(self):
        for separator in ("\uff1d", "\ufe66", "\u2550"):
            with self.subTest(separator=ascii(separator)):
                expect_parse_code(self, "APP_MODE" + separator + "on", "INVALID_LINE", expand=False)

    def test_nothing_is_loaded_next_to_a_spoofed_key(self):
        for key in list(SPOOFED_KEYS.values()) + ["APP" + ZWSP + "_MODE"]:
            with self.subTest(key=ascii(key)):
                target = {"KEEP": "1"}
                with self.assertRaises(DotenvCageError):
                    safe_load("A=1\n" + key + "=on", target=target)
                self.assertEqual(target, {"KEEP": "1"})


class LineEndingTests(unittest.TestCase):
    def test_lf_and_crlf_can_be_mixed(self):
        parsed = parse_dotenv("A=1\r\nB=2\n\r\n# note\r\nC='3'\r\nD=4", expand=False)
        self.assertEqual(parsed.values, {"A": "1", "B": "2", "C": "3", "D": "4"})

    def test_bare_carriage_returns_are_rejected(self):
        for text in (
            "A=1\rB=2",
            "A=1\r",
            "\rA=1",
            "A=1\r\r\nB=2",
            "A=1\n\rB=2",
            "A=1\r\nB=2\rC=3\n",
            "A='x\ry'",
        ):
            with self.subTest(text=ascii(text)):
                expect_parse_code(self, text, "CR_LINE_ENDING", expand=False)
                expect_parse_code(self, text.encode("utf-8"), "CR_LINE_ENDING", expand=False)

    def test_comment_does_not_hide_an_assignment_after_a_carriage_return(self):
        # A terminal shows only "B=2" here, but the whole line is a comment.
        scanned = scan_dotenv("#\rB=2", expand=False)
        self.assertIn("CR_LINE_ENDING", [finding.code for finding in scanned.findings])
        self.assertEqual(dict(scanned.values), {})

    def test_multiline_mode_still_rejects_a_bare_carriage_return(self):
        self.assertEqual(parse_dotenv("A='x\r\ny'", expand=False, allow_multiline=True).values, {"A": "x\ny"})
        self.assertIn("CR_LINE_ENDING", codes("A='x\ry'", allow_multiline=True))

    def test_other_line_breaks_do_not_start_an_assignment(self):
        # str.splitlines also splits at these.
        for codepoint in (0x0B, 0x0C, 0x1C, 0x1D, 0x1E, 0x85, 0x2028, 0x2029):
            with self.subTest(codepoint=hex(codepoint)):
                self.assertNotIn("B", scan_dotenv("A=1" + chr(codepoint) + "B=2", expand=False).values)


if __name__ == "__main__":
    unittest.main()
