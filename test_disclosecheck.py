import subprocess
import sys
import unittest
from pathlib import Path

from disclosecheck import check, timestamp

ROOT = Path(__file__).resolve().parent
NOW = timestamp("2030-01-01T00:00:00Z")
OK = b"Contact: mailto:security@example.com\r\nContact: tel:+1-201-555-0123\r\nContact: https://example.com/report\r\nExpires: 2030-06-01T00:00:00+02:00\r\n"


class DisclosecheckTests(unittest.TestCase):
    def test_ordered_contacts_crlf_and_offsets(self):
        self.assertEqual(check(OK, NOW), ([], []))

    def test_invalid_files(self):
        cases = [
            (OK + b"expires: 2030-06-01T00:00:00Z\n", "duplicate Expires"),
            (OK.replace(b"2030-06-01", b"2030-01-01"), "not in the future"),
            (OK.replace(b"https://", b"http://"), "supported https"),
            (OK.replace(b"+02:00", b""), "timezone-qualified"),
            (OK.replace(b"+02:00", b"+02:99"), "timezone-qualified"),
            (OK.replace(b"2030-06-01", b"2030-02-30"), "calendar date"),
            (b"-----BEGIN PGP SIGNED MESSAGE-----\n", "outside"),
            (b"#\xff", "not UTF-8"),
            (b" " * (32 * 1024 + 1), "exceeds"),
        ]
        for payload, error in cases:
            with self.subTest(error=error):
                self.assertIn(error, "\n".join(check(payload, NOW)[0]))

    def test_missing_fields_and_far_future(self):
        self.assertEqual(check(b"# only a comment\n", NOW)[0], ["missing Contact", "missing Expires"])
        errors, warnings = check(OK.replace(b"2030-06-01", b"2032-01-01"), NOW)
        self.assertFalse(errors)
        self.assertIn("365 days", warnings[0])

    def test_cli_exit_status(self):
        for date, expected in [("2030-01-01T00:00:00Z", 0), ("2031-01-01T00:00:00Z", 1), ("today", 2)]:
            result = subprocess.run([sys.executable, str(ROOT / "disclosecheck.py"),
                                     str(ROOT / "example.txt"), "--now", date],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, expected, result.stderr)
