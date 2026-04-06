#!/usr/bin/env python3

import argparse
import os
import sys
import time


def banner():
    print(r"""
  _______ _______ _____ _____ 
 |  ___|_   _|_   _|  __ \
 | |_    | |   | | | |  | |
 |  _|   | |   | | | |  | |
 | |    _| |_ _| |_| |__| |
 |_|   |_____|_____|_____/ 

      magic byte sniff
""")


def result_box(path, msg):
    print()
    print("  path: " + path)
    print("  type: " + msg)
    print()


def scan_steps(path):
    """print a few [+] lines (no spinner / no single-line refresh)."""
    name = os.path.basename(path)
    steps = [
        "[+] file: %s" % name,
        "[+] read up to 512 bytes",
        "[+] check magic signatures",
        "[+] done",
    ]
    for line in steps:
        print("  " + line)
        time.sleep(0.05)
    print()


def looks_like_text(b):
    b = b.replace(b"\x00", b" ")
    try:
        b.decode("ascii")
    except UnicodeDecodeError:
        return False
    for x in b:
        if x in (9, 10, 13):
            continue
        if x < 32 or x > 126:
            return False
    return True


def sniff(path):
    try:
        with open(path, "rb") as f:
            data = f.read(512)
    except OSError as e:
        return "error: cannot read file (%s)" % e

    if not data:
        return "empty"

    n = len(data)

    def head(k):
        return data[:k]

    def cut(i, j):
        return data[i : i + j]

    h32 = head(32)
    h16 = head(16)
    h4 = head(4)
    h3 = head(3)
    h2 = head(2)

    # --- start of the big dumb if chain ---
    if h32.startswith(b"\x89PNG\r\n\x1a\n") or h32.startswith(b"\x89PNG"):
        return "PNG image"
    if h32.startswith((b"GIF89a", b"GIF87a")):
        return "GIF image"
    if h32.startswith(b"%PDF-"):
        return "PDF document"
    if h32.startswith(b"\x7fELF"):
        return "ELF executable/object"
    if h32.startswith(b"\xca\xfe\xba\xbe"):
        return "Java class or Mach-O universal (fat) binary"
    if h32.startswith((b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf")):
        return "Mach-O binary (big-endian)"
    if h32.startswith(b"\xce\xfa\xed\xfe"):
        return "Mach-O binary (little-endian)"
    if h32.startswith(b"MZ"):
        return "DOS/Windows PE (MZ)"

    if h16.startswith(b"\xff\xd8\xff"):
        return "JPEG image"
    if h16.startswith(b"BM"):
        return "BMP image"
    if h16.startswith(b"\x1f\x8b"):
        return "gzip compressed"
    if h16.startswith(b"BZh"):
        return "bzip2 compressed"
    if h16.startswith(b"\xfd7zXZ\x00"):
        return "XZ compressed"
    if h16.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7-Zip archive"
    if h16.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return "RAR archive"

    if h16.startswith(b"RIFF") and n >= 12:
        tag = cut(8, 4)
        if tag == b"WEBP":
            return "WebP image"
        if tag == b"WAVE":
            return "WAV audio"
        if tag == b"AVI ":
            return "AVI video"
        return "RIFF container"

    # zip / jar / docx / etc
    if h16.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "ZIP archive (or JAR/ODF/DOCX/APK if structured)"

    if n >= 8 and cut(4, 4) == b"ftyp":
        return "MP4 / ISO Base Media (QuickTime/M4A/M4V family)"

    if h16.startswith(b"ID3"):
        return "MP3 audio (ID3 tag)"
    if h3.startswith((b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")):
        return "MP3 audio (frame sync)"

    if h16.startswith(b"OggS"):
        return "Ogg container (Ogg Vorbis/Opus/Theora)"
    if h16.startswith(b"fLaC"):
        return "FLAC audio"
    if h16.startswith(b"\x1a\x45\xdf\xa3"):
        return "Matroska/WebM (MKV/MKA/WebM)"

    if h16.startswith(b"SQLite format 3\x00"):
        return "SQLite database"

    if h4.startswith(b"%!PS"):
        return "PostScript / EPS"

    if h4.startswith(b"\xef\xbb\xbf"):
        return "UTF-8 text (BOM)"
    if h4.startswith(b"\xfe\xff"):
        return "UTF-16 BE text (BOM)"
    if h4.startswith(b"\xff\xfe"):
        return "UTF-16 LE text (BOM)"

    if n >= 265 and cut(257, 5) == b"ustar":
        return "tar archive (POSIX ustar)"

    if h2.startswith(b"#!"):
        return "script with shebang (text)"

    if looks_like_text(data[:256]):
        return "text (printable ASCII/whitespace, no known binary signature)"

    return "unknown binary (no matching signature)"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("file", help="file to check")
    p.add_argument(
        "--no-animation",
        action="store_true",
        help="skip [+] step lines",
    )
    p.add_argument("-q", "--quiet", action="store_true", help="type only")
    args = p.parse_args()

    path = args.file
    if not os.path.exists(path):
        print("ftid: not found:", path, file=sys.stderr)
        return 1
    if os.path.isdir(path):
        print("ftid: directory:", path, file=sys.stderr)
        return 1

    quiet = args.quiet
    anim = sys.stdout.isatty() and not args.no_animation and not quiet

    if not quiet:
        banner()
        if anim:
            scan_steps(path)

    out = sniff(path)

    if quiet:
        print(out)
        return 1 if out.startswith("error:") else 0

    result_box(path, out)
    return 1 if out.startswith("error:") else 0


if __name__ == "__main__":
    sys.exit(main())
