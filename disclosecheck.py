import argparse
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

VERSION = "0.1.0"
LIMIT = 32 * 1024
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")
FIELD = re.compile(r"([A-Za-z][A-Za-z0-9-]*): +(\S.*)")
URI = re.compile(r"[A-Za-z0-9:/?#\[\]@!$&'()*+,;=._~%\-]+")
ADDRESS = re.compile(r"[^@/;,]+@[^@/;,]+")
PHONE = re.compile(r"\+[0-9][0-9().-]*(?:;ext=[0-9]+)?")


def timestamp(value):
    if not STAMP.fullmatch(value):
        raise ValueError("expected a timezone-qualified timestamp")
    if value[-1] in "Zz":
        value = value[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("invalid calendar date or time") from None


def contact_ok(value):
    if not URI.fullmatch(value) or re.search(r"%(?![A-Fa-f0-9]{2})", value):
        return False
    try:
        url = urlsplit(value)
        if url.scheme == "https":
            return bool(url.hostname and url.username is None and url.port != 0)
        if url.scheme == "mailto":
            return bool(not url.netloc and not url.fragment and ADDRESS.fullmatch(url.path))
        if url.scheme == "tel":
            return bool(not (url.netloc or url.query or url.fragment) and PHONE.fullmatch(url.path))
    except ValueError:
        return False
    return False


def check(raw, now):
    if len(raw) > LIMIT:
        return ["file exceeds 32 KiB"], []
    try:
        data = raw.decode("utf-8").replace("\r\n", "\n")
    except UnicodeError:
        return ["file is not UTF-8"], []
    if data.lstrip().startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        return ["OpenPGP clearsigned files are outside this check's scope"], []
    if any((ord(c) < 32 and c not in "\n\t") or 127 <= ord(c) <= 159 for c in data):
        return ["unexpected control character in file"], []
    errors, warnings = [], []
    contacts = expires = languages = 0
    for number, line in enumerate(data.split("\n"), 1):
        line = line.rstrip(" \t")
        if not line or line.startswith("#"):
            continue
        pair = FIELD.fullmatch(line)
        if not pair:
            errors.append(f"line {number}: expected Name: value")
            continue
        name, value = pair.groups()
        match name.lower():
            case "contact":
                contacts += 1
                if not contact_ok(value):
                    errors.append(f"line {number}: expected a supported https, mailto, or global tel URI")
            case "expires":
                expires += 1
                if expires > 1:
                    errors.append(f"line {number}: duplicate Expires")
                    continue
                try:
                    expiry = timestamp(value)
                except ValueError as error:
                    errors.append(f"line {number}: Expires: {error}")
                    continue
                if expiry <= now:
                    errors.append(f"line {number}: Expires is not in the future")
                elif expiry - now >= timedelta(days=365):
                    warnings.append(f"line {number}: Expires is at least 365 days away")
            case "preferred-languages":
                languages += 1
                if languages > 1:
                    errors.append(f"line {number}: duplicate Preferred-Languages")
    if not contacts:
        errors.append("missing Contact")
    if not expires:
        errors.append("missing Expires")
    return errors, warnings


def main(argv=None):
    parser = argparse.ArgumentParser(prog="disclosecheck", description="Check a local unsigned security.txt.")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("file", type=Path)
    parser.add_argument("--now", metavar="TIMESTAMP", help="override current time for a reproducible check")
    args = parser.parse_args(argv)
    try:
        now = timestamp(args.now) if args.now is not None else datetime.now(timezone.utc)
    except ValueError as error:
        parser.error(f"--now: {error}")
    try:
        with args.file.open("rb") as file:
            data = file.read(LIMIT + 1)
    except OSError:
        print("disclosecheck: could not read file", file=sys.stderr)
        return 2
    errors, warnings = check(data, now)
    for item in warnings:
        print(f"warning: {item}", file=sys.stderr)
    for item in errors:
        print(f"error: {item}", file=sys.stderr)
    if not errors:
        print("security.txt: baseline checks passed")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
