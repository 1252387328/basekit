"""Zero-dependency developer encoding/decoding and hex-dump toolkit."""

from .core import (
    SCHEMES,
    BaseKitError,
    decode_text,
    detect_encodings,
    encode_bytes,
    format_hexdump,
)

__all__ = [
    "SCHEMES",
    "BaseKitError",
    "decode_text",
    "detect_encodings",
    "encode_bytes",
    "format_hexdump",
]
__version__ = "0.1.0"
