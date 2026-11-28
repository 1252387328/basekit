import io
import json
import unittest
from contextlib import redirect_stdout

from basekit.cli import main
from basekit.core import (
    BaseKitError,
    decode_text,
    detect_encodings,
    encode_bytes,
    format_hexdump,
)


class TestBaseKit(unittest.TestCase):
    def test_roundtrip_all_schemes(self) -> None:
        sample = b"hello world & <tag>"
        for sc in ("base64", "base64url", "base32", "base58", "hex", "url", "html"):
            enc = encode_bytes(sample, sc)
            self.assertEqual(decode_text(enc, sc), sample, msg=sc)

    def test_base58_leading_zeros(self) -> None:
        raw = b"\x00\x00abc"
        enc = encode_bytes(raw, "b58")
        self.assertTrue(enc.startswith("11"))
        self.assertEqual(decode_text(enc, "b58"), raw)

    def test_detect_and_hexdump(self) -> None:
        hits = detect_encodings("aGVsbG8gd29ybGQ=")
        self.assertEqual(hits[0]["scheme"], "base64")
        self.assertEqual(hits[0]["preview"], "hello world")
        dump = format_hexdump(b"ABCD", width=8)
        self.assertIn("41 42 43 44", dump)
        self.assertIn("|ABCD|", dump)

    def test_invalid_inputs(self) -> None:
        with self.assertRaises(BaseKitError):
            decode_text("0OIl", "b58")
        with self.assertRaises(BaseKitError):
            encode_bytes(b"hi", "unknown")

    def test_cli_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--json", "encode", "b64", "hello"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(buf.getvalue())["encoded"], "aGVsbG8=")


if __name__ == "__main__":
    unittest.main()
