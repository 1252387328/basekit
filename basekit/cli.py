"""Command-line interface for basekit."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .core import (
    SCHEMES,
    BaseKitError,
    decode_text,
    detect_encodings,
    encode_bytes,
    format_hexdump,
    normalize_scheme,
)


def _read_bytes(text: Optional[str], file_path: Optional[str]) -> bytes:
    if file_path:
        try:
            with open(file_path, "rb") as fh:
                return fh.read()
        except OSError as exc:
            raise BaseKitError(f"Cannot read '{file_path}': {exc}") from exc
    if text is not None:
        return text.encode("utf-8")
    if not sys.stdin.isatty():
        return sys.stdin.buffer.read()
    raise BaseKitError("No input provided (pass text, --file, or pipe stdin)")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="basekit",
        description="Encode, decode, auto-detect and hex-dump common encodings.",
    )
    parser.add_argument("--version", action="version", version=f"basekit {__version__}")
    parser.add_argument("--json", action="store_true", help="Output JSON")

    sub = parser.add_subparsers(dest="command", required=True)

    p_enc = sub.add_parser("encode", help=f"Encode bytes/text ({', '.join(SCHEMES)})")
    p_enc.add_argument("scheme", help="Encoding scheme (e.g. b64, b64url, b32, b58, hex, url, html)")
    p_enc.add_argument("text", nargs="?", default=None, help="UTF-8 text (or use --file / stdin)")
    p_enc.add_argument("-f", "--file", default=None, help="Read raw bytes from file")
    p_enc.add_argument("--no-pad", action="store_true", help="Omit '=' padding where applicable")

    p_dec = sub.add_parser("decode", help="Decode an encoded string")
    p_dec.add_argument("scheme", help="Encoding scheme")
    p_dec.add_argument("text", nargs="?", default=None, help="Encoded string (or use --file / stdin)")
    p_dec.add_argument("-f", "--file", default=None, help="Read encoded text from file")

    p_det = sub.add_parser("detect", help="Detect which encodings cleanly decode the input")
    p_det.add_argument("text", nargs="?", default=None, help="Encoded string (or stdin)")

    p_hex = sub.add_parser("hexdump", help="Format file or text as a canonical hex dump")
    p_hex.add_argument("file", nargs="?", default=None, help="File path (or use --text / stdin)")
    p_hex.add_argument("--text", default=None, help="Dump UTF-8 bytes of a string")
    p_hex.add_argument("--width", type=int, default=16, help="Bytes per row (default: 16)")
    p_hex.add_argument("--limit", type=int, default=0, help="Max bytes to display (0 = all)")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "encode":
            sc = normalize_scheme(args.scheme)
            raw = _read_bytes(args.text, args.file)
            out = encode_bytes(raw, sc, no_pad=args.no_pad)
            if args.json:
                print(json.dumps({"scheme": sc, "input_bytes": len(raw), "encoded": out}, indent=2))
            else:
                print(out)
            return 0

        if args.command == "decode":
            sc = normalize_scheme(args.scheme)
            raw_in = _read_bytes(args.text, args.file).decode("utf-8")
            decoded = decode_text(raw_in, sc)
            if args.json:
                try:
                    utf8_txt: Optional[str] = decoded.decode("utf-8")
                except UnicodeDecodeError:
                    utf8_txt = None
                print(
                    json.dumps(
                        {
                            "scheme": sc,
                            "byte_length": len(decoded),
                            "text": utf8_txt,
                            "hex": decoded.hex(),
                        },
                        indent=2,
                    )
                )
            else:
                try:
                    print(decoded.decode("utf-8"))
                except UnicodeDecodeError:
                    print(format_hexdump(decoded))
            return 0

        if args.command == "detect":
            raw_in = _read_bytes(args.text, None).decode("utf-8")
            hits = detect_encodings(raw_in)
            if args.json:
                print(json.dumps(hits, indent=2))
            else:
                if not hits:
                    print("No matching encodings detected", file=sys.stderr)
                    return 1
                for h in hits:
                    preview = repr(h["preview"]) if h["preview"] is not None else f"<binary {h['byte_length']}B: {str(h['hex'])[:32]}>"
                    print(f"{str(h['scheme']):10s}  ({h['byte_length']:3d}B)  {preview}")
            return 0

        if args.command == "hexdump":
            raw = _read_bytes(args.text, args.file)
            dump = format_hexdump(raw, width=args.width, limit=args.limit)
            if args.json:
                print(json.dumps({"byte_length": len(raw), "hex": raw.hex(), "hexdump": dump}, indent=2))
            else:
                print(dump)
            return 0

    except BaseKitError as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}), file=sys.stderr)
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
