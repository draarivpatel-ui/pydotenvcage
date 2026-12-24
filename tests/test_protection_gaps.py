import time
import unittest

from pydotenvcage import DotenvCageError, audit_dotenv, parse_dotenv, redact_dotenv, validate_schema

SECRET = "hunter2zz"
AWS = "AKIA" + "IOSFODNN7EXAMPLE"


class ProtectionGapTests(unittest.TestCase):
    def kinds(self, value):
        report = audit_dotenv("A=" + value, context="committed")
        return [item.message for item in report.findings if item.code == "SECRET_LIKE_VALUE"]

    def test_secret_scan_of_a_long_url_is_linear(self):
        for body in (":" * 64000, "a:" * 32000):
            started = time.monotonic()
            audit_dotenv("A=a://" + body)
            self.assertLess(time.monotonic() - started, 3.0)

    def test_database_url_forms_with_a_password(self):
        for value in ("redis://:secretpw@host:6379", "jdbc:postgresql://u:pw@h/db", "dsn=postgres://u:pw@h/db", "'{\"u\":\"postgres://u:pw@h/db\"}'", "postgres://u:p@ss@h/db"):
            self.assertTrue(self.kinds(value), value)
        for value in ("postgres://h:5432/db", "postgres://u@h/db", "https://h/a:b@c", "postgres://u:@h/db"):
            self.assertEqual(self.kinds(value), [], value)

    def test_a_key_marker_in_a_comment_keeps_the_rest_of_the_file(self):
        self.assertEqual(redact_dotenv("# paste -----BEGIN RSA PRIVATE KEY----- below\nB=1"),
                         "# paste -----BEGIN RSA PRIVATE KEY----- below\nB=<redacted>")

    def test_comment_findings_are_bounded(self):
        report = audit_dotenv(("# " + AWS + "\n") * 1000, context="committed")
        self.assertFalse(report.ok)
        self.assertEqual(len(report.findings), 256)

    def test_url_paths_with_spaces_still_pass(self):
        for value in ("sqlite:///C:/Program Files/a.db", "file:///srv/My Documents/a"):
            self.check(value, {"type": "url"})

    def test_more_repository_tokens_and_private_keys(self):
        self.assertTrue(self.kinds("glpat-" + "a1B2" * 5))
        self.assertTrue(self.kinds("-----BEGIN PGP PRIVATE KEY BLOCK-----"))

    def test_secrets_in_comments(self):
        for text in ("# KEY=" + AWS, "A=1 # " + AWS, "A='x' # " + AWS):
            self.assertFalse(audit_dotenv(text, context="committed").ok, text)
            self.assertTrue(audit_dotenv(text).ok, text)
        self.assertTrue(audit_dotenv("# DB=postgres://user:password@localhost/db", context="example").ok)

    def test_unknown_context_is_refused(self):
        with self.assertRaises(DotenvCageError):
            audit_dotenv("A=" + AWS, context="commited")

    def test_code_loading_runtime_keys(self):
        for key in ("JAVA_TOOL_OPTIONS", "DOTNET_STARTUP_HOOKS", "PYTHONBREAKPOINT", "GIT_CONFIG_COUNT", "DYLD_FRAMEWORK_PATH", "PERL5DB", "PS4", "GCONV_PATH", "ZDOTDIR"):
            with self.assertRaises(DotenvCageError, msg=key) as caught:
                parse_dotenv(key + "=/tmp/x")
            self.assertEqual(caught.exception.code, "DANGEROUS_KEY")
        for key in ("LD_PROJECT", "HTTP_PROXY", "TMPDIR", "NODE_ENV", "JAVA_HOME", "GIT_SHA", "NODE_EXTRA_CA_CERTS"):
            self.assertEqual(parse_dotenv(key + "=x").values, {key: "x"})

    def test_allow_runtime_keys_as_one_string_is_one_key(self):
        with self.assertRaises(DotenvCageError):
            parse_dotenv("GIT_SSH=x", allow_runtime_keys="GIT_SSH_COMMAND")
        self.assertEqual(parse_dotenv("PATH=x", allow_runtime_keys="PATH").values, {"PATH": "x"})

    def test_invisible_format_characters(self):
        for cp in (0xAD, 0x180E, 0x2061, 0x206A, 0xE0041):
            with self.assertRaises(DotenvCageError, msg=hex(cp)):
                parse_dotenv("A=x" + chr(cp) + "y")

    def test_unpaired_surrogate_is_a_finding(self):
        report = audit_dotenv("A=\ud800")
        self.assertEqual([item.code for item in report.findings], ["INVALID_ENCODING"])

    def test_redaction_of_first_line_after_a_byte_order_mark(self):
        self.assertTrue(parse_dotenv("\ufeffA=" + SECRET).values)
        self.assertEqual(redact_dotenv("\ufeffA=" + SECRET), "\ufeffA=<redacted>")
        self.assertNotIn(SECRET, redact_dotenv(("\ufeffA=" + SECRET).encode("utf-8")))

    def test_redaction_of_assignments_other_loaders_accept(self):
        for text in ("A.B=" + SECRET, "A-B=" + SECRET, "A: " + SECRET, "set A=" + SECRET, "A+=" + SECRET, '"A"=' + SECRET,
                     'A="""\n' + SECRET + '\n"""', "A='''\n" + SECRET + "'''",
                     "A=-----BEGIN PRIVATE KEY-----\n" + SECRET + "\n-----END PRIVATE KEY-----"):
            result = redact_dotenv(text + "\nB=1\n# note")
            self.assertNotIn(SECRET, result, text)
            self.assertTrue(result.endswith("\nB=<redacted>\n# note"), result)

    def check(self, value, rule):
        validate_schema({"K": value}, {"keys": {"K": rule}})

    def test_schema_values_are_checked_to_the_last_character(self):
        for value, rule in (("5\n", {"type": "integer"}), ("5\n", {"type": "number"}), ("9" * 5000, {"type": "integer"}),
                            ("NaN", {"type": "json"}), ("http://h\n", {"type": "url"}), ("http://h x", {"type": "url"}),
                            ("http://:80", {"type": "url"}), ("http://h:99999", {"type": "url"}),
                            ("javascript:1", {"type": "url", "protocols": "https:"}), ("x", {"type": ["string"]})):
            with self.assertRaises(DotenvCageError, msg=repr((value[:20], rule))):
                self.check(value, rule)
        for value, rule in (("-5", {"type": "integer"}), ("9007199254740991", {"type": "integer"}), ("-9007199254740991", {"type": "integer"}),
                            ("1.5e3", {"type": "number"}), ("postgres://u:p@h:5432/db", {"type": "url"}), ("http://[::1]:80/", {"type": "url"}),
                            ("mailto:a@b.c", {"type": "url"}), ("https://h", {"type": "url", "protocols": ["https:"]})):
            self.check(value, rule)

    def test_url_password_may_hold_a_quote(self):
        for value in ("postgres://u:pa\"ss@h/db", "postgres://u:pa'ss@h/db", "\"postgres://u:it's@h/db\""):
            self.assertTrue(self.kinds(value), value)
        self.assertEqual(self.kinds("'{\"u\":\"postgres://h\",\"e\":\"x:y@b\"}'"), [])

    def test_urls_with_several_hosts_are_accepted(self):
        for value in ("mongodb://u:p@a:27017,b:27017/db?replicaSet=rs", "postgresql://a:5432,b:5432/db"):
            self.check(value, {"type": "url"})

    def test_redaction_of_more_loose_lines(self):
        for text in ("A:B=" + SECRET, "A:=" + SECRET, "'A#B'=" + SECRET, "A=`x\n" + SECRET + "`"):
            result = redact_dotenv(text + "\nB=1\n# note")
            self.assertNotIn(SECRET, result, text)
            self.assertTrue(result.endswith("\nB=<redacted>\n# note"), result)

    def test_redaction_time_is_linear(self):
        for text in ("a" + " " * 60000, " " * 60000, "a:" * 30000, "x y" + " " * 60000 + "z"):
            started = time.monotonic()
            self.assertEqual(redact_dotenv(text), text)
            self.assertLess(time.monotonic() - started, 3.0)

    def test_unpaired_surrogate_in_an_expansion_value_is_refused(self):
        with self.assertRaises(DotenvCageError) as caught:
            parse_dotenv("A=${X}", expansion_env={"X": "/p\udcff"})
        self.assertEqual(caught.exception.code, "INVALID_ENCODING")


if __name__ == "__main__":
    unittest.main()
