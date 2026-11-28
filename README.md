# basekit

Encode, decode, auto-detect and hex-dump common developer text/binary encodings (`base64`, `base64url`, `base32`, `base58`, `hex`, `url`, `html`). Zero dependencies.

## Install

```bash
pip install .
```

Or run without installing:

```bash
python3 -m basekit --help
```

## Usage

### Encode & decode

```bash
basekit encode b64 "hello world"
# aGVsbG8gd29ybGQ=

basekit encode b58 "hello world"
# StV1DL6CwTryKyV

basekit decode b64url "aGVsbG8gd29ybGQ"
# hello world
```

### Auto-detect possible encodings

```bash
basekit detect "aGVsbG8gd29ybGQ="
basekit detect "68656c6c6f" --json
```

### Canonical hex dump

```bash
basekit hexdump --text "Hello, world!"
basekit hexdump path/to/file.bin --limit 64
```

## Run tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT
