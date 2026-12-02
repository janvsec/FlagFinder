# FlagFinder

A small Python tool for CTFs. Point it at a challenge folder and it pulls readable strings out of every file, then searches them for flags, including flags hidden under a layer of encoding.

## What it does

1. Walks the folder recursively (skips `.git` and `__pycache__`).
2. Extracts ASCII and UTF-16LE strings (4+ chars) from every file, binary or not, like `strings`.
3. Searches them for your flag formats (case-insensitive).
4. Tries to decode each string as Base64 (incl. URL-safe), hex, URL encoding and ROT13, plus a second Base64 layer, and searches the result again.

## Usage

Needs Python 3, no extra packages.

Edit the config at the top of `main.py`:

```python
DIR = "/home/username/ctf/challenge101"   # folder to scan

FLAG_PATTERNS = [                          # your CTF's flag formats
    r"KYBER\{[^{}\r\n]{1,500}\}",
    r"FLAG\{[^{}\r\n]{1,500}\}",
    r"SK-CERT\{[^{}\r\n]{1,500}\}",
]

MAX_FILE_SIZE = None                       # bytes, or None for no limit
```

Then run:

```bash
python3 main.py
```

## Output

- `output.txt`: every extracted string, grouped by file
- `flag.txt`: the flags it found, one per line (empty if none)

Both are written to the current working directory.

## Limits

Static analysis only: it won't find flags that are encrypted, compressed (zip, gzip), or assembled at runtime. Decoding runs per extracted string, so an encoded flag has to sit in its own string.

## License

AGPL-3.0
