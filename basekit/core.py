"""Core encoders, decoders, encoding detector and canonical hex dumper."""

from __future__ import annotations

import base64
import html
from typing import Dict, List, Tuple
import urllib.parse

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}

SCHEMES: Tuple[str, ...] = (
    "base64",
    "base64url",
    "base32",
    "base58",
    "hex",
    "url",
    "html",
)

_ALIASES: Dict[str, str] = {
    "b64": "base64",
    "b64url": "base64url",
    "base64-url": "base64url",
    "b32": "base32",
    "b58": "base58",
    "base16": "hex",
    "percent": "url",
    "urlencode": "url",
}


class BaseKitError(ValueError):
    """Raised on unsupported scheme or invalid encoded input."""


def normalize_scheme(name: str) -> str:
    key = name.strip().lower()
    key = _ALIASES.get(key, key)
    if key not in SCHEMES:
        raise BaseKitError(f"Unsupported scheme '{name}' (choose from {', '.join(SCHEMES)})")
    return key


def _b58_encode(data: bytes) -> str:
    if not data:
        return ""
    leading_zeros = 0
    for b in data:
        if b == 0:
            leading_zeros += 1
        else:
            break
    num = int.from_bytes(data, "big")
    chars: List[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])
    return ("1" * leading_zeros) + "".join(reversed(chars))


def _b58_decode(text: str) -> bytes:
    if not text:
        return b""
    leading_ones = 0
    for ch in text:
        if ch == "1":
            leading_ones += 1
        else:
            break
    num = 0
    for ch in text:
        val = _B58_MAP.get(ch)
        if val is None:
            raise BaseKitError(f"Invalid Base58 character '{ch}'")
        num = num * 58 + val
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return (b"\x00" * leading_ones) + raw


def encode_bytes(data: bytes, scheme: str, *, no_pad: bool = False) -> str:
    sc = normalize_scheme(scheme)
    if sc == "base64":
        out = base64.b64encode(data).decode("ascii")
        return out.rstrip("=") if no_pad else out
    if sc == "base64url":
        out = base64.urlsafe_b64encode(data).decode("ascii")
        return out.rstrip("=") if no_pad else out
    if sc == "base32":
        out = base64.b32encode(data).decode("ascii")
        return out.rstrip("=") if no_pad else out
    if sc == "base58":
        return _b58_encode(data)
    if sc == "hex":
        return data.hex()
    if sc == "url":
        return urllib.parse.quote_from_bytes(data, safe="")
    if sc == "html":
        try:
            txt = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BaseKitError("HTML entity encoding requires valid UTF-8 input") from exc
        return html.escape(txt, quote=True)
    raise BaseKitError(f"Unsupported scheme '{scheme}'")


def decode_text(text: str, scheme: str) -> bytes:
    sc = normalize_scheme(scheme)
    cleaned = text.strip()
    try:
        if sc == "base64":
            compact = "".join(cleaned.split())
            pad = (-len(compact)) % 4
            return base64.b64decode(compact + ("=" * pad), validate=True)
        if sc == "base64url":
            compact = "".join(cleaned.split())
            pad = (-len(compact)) % 4
            return base64.urlsafe_b64decode(compact + ("=" * pad))
        if sc == "base32":
            compact = "".join(cleaned.split()).upper()
            pad = (-len(compact)) % 8
            return base64.b32decode(compact + ("=" * pad), casefold=True)
        if sc == "base58":
            return _b58_decode("".join(cleaned.split()))
        if sc == "hex":
            compact = "".join(cleaned.split())
            if compact.startswith(("0x", "0X")):
                compact = compact[2:]
            return bytes.fromhex(compact)
        if sc == "url":
            return urllib.parse.unquote_to_bytes(cleaned)
        if sc == "html":
            return html.unescape(text).encode("utf-8")
    except Exception as exc:
        if isinstance(exc, BaseKitError):
            raise
        raise BaseKitError(f"Failed to decode as {sc}: {exc}") from exc
    raise BaseKitError(f"Unsupported scheme '{scheme}'")


def _printable_ratio(raw: bytes) -> Tuple[bool, str, float]:
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, "", 0.0
    if not txt:
        return True, "", 1.0
    printable = sum(1 for ch in txt if ch.isprintable() or ch in "\n\r\t")
    return True, txt, printable / len(txt)


def detect_encodings(text: str) -> List[Dict[str, object]]:
    """Probe which schemes cleanly decode text and score printable UTF-8 likelihood."""
    cleaned = text.strip()
    if not cleaned:
        return []
    candidates: List[Dict[str, object]] = []
    for sc in ("hex", "base64", "base64url", "base32", "base58", "url", "html"):
        if sc == "url" and "%" not in cleaned:
            continue
        if sc == "html" and "&" not in cleaned:
            continue
        try:
            raw = decode_text(cleaned, sc)
        except BaseKitError:
            continue
        if not raw:
            continue
        if sc == "base64url" and any(r["scheme"] == "base64" and r["hex"] == raw.hex() for r in candidates):
            continue
        is_utf8, preview, ratio = _printable_ratio(raw)
        candidates.append(
            {
                "scheme": sc,
                "byte_length": len(raw),
                "utf8": is_utf8,
                "printable_ratio": round(ratio, 3),
                "preview": preview[:120] if is_utf8 and ratio >= 0.85 else None,
                "hex": raw.hex(),
            }
        )
    candidates.sort(key=lambda c: (-(1 if c["preview"] is not None else 0), -float(c["printable_ratio"]), c["scheme"]))
    return candidates


def format_hexdump(data: bytes, *, width: int = 16, limit: int = 0) -> str:
    """Format bytes in classic offset | hex | ASCII hexdump layout."""
    view = data[:limit] if limit and limit > 0 else data
    lines: List[str] = []
    for offset in range(0, len(view), width):
        chunk = view[offset : offset + width]
        hex_parts = [f"{b:02x}" for b in chunk]
        mid = width // 2
        left = " ".join(hex_parts[:mid])
        right = " ".join(hex_parts[mid:])
        hex_col = f"{left}  {right}" if width >= 8 else " ".join(hex_parts)
        expected_hex_w = width * 3 - 1 + (1 if width >= 8 else 0)
        ascii_col = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}  {hex_col.ljust(expected_hex_w)}  |{ascii_col}|")
    if limit and len(data) > limit:
        lines.append(f"... ({len(data) - limit} more bytes omitted)")
    return "\n".join(lines)
