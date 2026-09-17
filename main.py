#!/usr/bin/env python3

import os
import re
import base64
import binascii
import codecs
from pathlib import Path

# ============================================================
# CONFIG
# ============================================================

DIR = "/home/username/ctf/challenge101"

OUTPUT_FILE = "output.txt"
FLAG_FILE = "flag.txt"

# Add/remove formats as needed.
FLAG_PATTERNS = [
    r"KYBER\{[^{}\r\n]{1,500}\}",
    r"FLAG\{[^{}\r\n]{1,500}\}",
    r"SK-CERT\{[^{}\r\n]{1,500}\}",
]

# Maximum size of a file to read.
# Set to None for no limit.
MAX_FILE_SIZE = None

# ============================================================
# HELPERS
# ============================================================

def is_probably_binary(data):
    """
    Rough binary detection.
    We still process binary files because strings() can contain
    useful information in them.
    """
    if not data:
        return False

    sample = data[:8192]

    if b"\x00" in sample:
        return True

    non_printable = sum(
        1 for b in sample
        if b < 32 and b not in (9, 10, 13)
    )

    return non_printable / len(sample) > 0.10


def extract_strings(data):
    """
    Similar idea to the Unix 'strings' command:
    extract printable ASCII sequences.
    """

    # ASCII strings
    ascii_strings = re.findall(
        rb"[\x20-\x7e]{4,}",
        data
    )

    # UTF-16LE strings
    utf16_strings = re.findall(
        rb"(?:[\x20-\x7e]\x00){4,}",
        data
    )

    result = []

    for s in ascii_strings:
        try:
            result.append(s.decode("utf-8", errors="ignore"))
        except Exception:
            pass

    for s in utf16_strings:
        try:
            result.append(
                s.decode("utf-16le", errors="ignore")
            )
        except Exception:
            pass

    return result


def flag_matches(text):
    """
    Search text for all configured flag formats.
    """
    found = set()

    for pattern in FLAG_PATTERNS:
        for match in re.findall(pattern, text, re.IGNORECASE):
            if isinstance(match, tuple):
                match = "".join(match)

            found.add(match)

    return found


def try_base64(s):
    """
    Try Base64 decoding.
    """
    s = s.strip()

    if len(s) < 8:
        return None

    # Base64 normally consists of these characters.
    if not re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
        return None

    # Remove URL-safe ambiguity.
    candidate = s.replace("-", "+").replace("_", "/")

    # Base64 requires padding.
    candidate += "=" * (-len(candidate) % 4)

    try:
        decoded = base64.b64decode(
            candidate,
            validate=False
        )

        if decoded:
            return decoded
    except Exception:
        pass

    return None


def try_hex(s):
    """
    Try hexadecimal decoding.
    """
    s = s.strip()

    if len(s) < 8:
        return None

    if len(s) % 2 != 0:
        return None

    if not re.fullmatch(r"[0-9a-fA-F]+", s):
        return None

    try:
        return bytes.fromhex(s)
    except Exception:
        return None


def try_url_decode(s):
    try:
        from urllib.parse import unquote

        decoded = unquote(s)

        if decoded != s:
            return decoded

    except Exception:
        pass

    return None


def try_rot13(s):
    try:
        decoded = codecs.decode(s, "rot_13")

        if decoded != s:
            return decoded

    except Exception:
        pass

    return None


# ============================================================
# RECURSIVE SCANNER
# ============================================================

def scan_directory(directory):
    print(f"[+] Scanning: {directory}")
    print()

    all_strings = []

    file_count = 0

    for root, dirs, files in os.walk(directory):

        # Avoid scanning our own output files if they are inside DIR.
        dirs[:] = [
            d for d in dirs
            if d not in {
                ".git",
                "__pycache__"
            }
        ]

        for filename in files:

            path = os.path.join(root, filename)

            try:
                size = os.path.getsize(path)

                if MAX_FILE_SIZE is not None:
                    if size > MAX_FILE_SIZE:
                        print(
                            f"[SKIP SIZE] {path} ({size} bytes)"
                        )
                        continue

                with open(path, "rb") as f:
                    data = f.read()

                strings = extract_strings(data)

                if strings:
                    all_strings.append(
                        f"\n\n===== FILE: {path} =====\n"
                    )

                    all_strings.extend(strings)

                file_count += 1

                print(
                    f"\r[+] Files scanned: {file_count}",
                    end="",
                    flush=True
                )

            except (PermissionError, OSError) as e:
                print(
                    f"\n[!] Could not read {path}: {e}"
                )

    print()
    print(f"[+] Finished. Files scanned: {file_count}")

    return "\n".join(all_strings)


# ============================================================
# FLAG SCANNING
# ============================================================

def scan_for_flags(text):
    found = set()

    # Direct search
    found.update(flag_matches(text))

    return found


# ============================================================
# DECODE / OBFUSCATION SEARCH
# ============================================================

def decode_and_search(text):
    found = set()

    lines = text.splitlines()

    # --------------------------------------------------------
    # First try individual strings.
    # --------------------------------------------------------

    for line in lines:

        candidates = []

        stripped = line.strip()

        if not stripped:
            continue

        # Base64
        decoded = try_base64(stripped)

        if decoded:
            candidates.append(
                decoded.decode(
                    "utf-8",
                    errors="ignore"
                )
            )

        # Hex
        decoded = try_hex(stripped)

        if decoded:
            candidates.append(
                decoded.decode(
                    "utf-8",
                    errors="ignore"
                )
            )

        # URL encoding
        decoded = try_url_decode(stripped)

        if decoded:
            candidates.append(decoded)

        # ROT13
        decoded = try_rot13(stripped)

        if decoded:
            candidates.append(decoded)

        for candidate in candidates:

            # Directly decoded flag
            found.update(
                flag_matches(candidate)
            )

            # ------------------------------------------------
            # Try another Base64 layer.
            # ------------------------------------------------

            second = try_base64(candidate)

            if second:
                second_text = second.decode(
                    "utf-8",
                    errors="ignore"
                )

                found.update(
                    flag_matches(second_text)
                )

    return found


# ============================================================
# MAIN
# ============================================================

def main():

    if not os.path.isdir(DIR):
        print(f"[!] Directory does not exist: {DIR}")
        return

    print("=" * 60)
    print(" Recursive static string scanner")
    print("=" * 60)
    print(f"Directory: {DIR}")
    print()

    # --------------------------------------------------------
    # Scan everything
    # --------------------------------------------------------

    output = scan_directory(DIR)

    # --------------------------------------------------------
    # Save raw strings
    # --------------------------------------------------------

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8",
        errors="ignore"
    ) as f:
        f.write(output)

    print(f"[+] Saved strings to {OUTPUT_FILE}")

    # --------------------------------------------------------
    # Direct flag search
    # --------------------------------------------------------

    flags = scan_for_flags(output)

    # --------------------------------------------------------
    # Decode and search
    # --------------------------------------------------------

    decoded_flags = decode_and_search(output)

    flags.update(decoded_flags)

    # --------------------------------------------------------
    # Print results
    # --------------------------------------------------------

    print()
    print("=" * 60)
    print(" FLAG RESULTS")
    print("=" * 60)

    if flags:

        for flag in sorted(flags):
            print(f"[FLAG] {flag}")

        with open(
            FLAG_FILE,
            "w",
            encoding="utf-8"
        ) as f:
            for flag in sorted(flags):
                f.write(flag + "\n")

        print()
        print(f"[+] Flags saved to {FLAG_FILE}")

    else:
        print("[!] No flags found.")

        # Create empty flag file anyway.
        open(FLAG_FILE, "w").close()


if __name__ == "__main__":
    main()
