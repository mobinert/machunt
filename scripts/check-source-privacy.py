#!/usr/bin/env python3
"""Check the generated source tarball before it is made public."""
import argparse
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath

RETIRED_RECORDING = "50cc10000e990fb4073fabd4910a0317cb0151e3f09ece3c53c6f8d4c6a2b595"
SAMPLE_REPORT = PurePosixPath("docs/demo/report.html")
STATE_FILES = {"state.lock", "baseline.json", "latest.json", ".machunt_baseline.txt"}
CREDENTIAL_FILES = {".envrc", ".netrc", ".npmrc", ".pypirc", "credentials", "credentials.json",
                    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
PRIVATE_TREES = {".git", ".ssh", ".aws", ".gnupg", ".appledouble"}
UUID_STATE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.json")
TOKENS = re.compile(
    rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|"
    rb"\bgh[pousr]_[a-zA-Z0-9]{25,}|\bgithub_pat_[a-zA-Z0-9_]{40,}|"
    rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bAIza[a-zA-Z0-9_-]{35}|"
    rb"\bxox[baprs]-[a-zA-Z0-9-]{15,}|\bsk-(?:proj-|svcacct-)?[a-zA-Z0-9_-]{28,}"
)


def check_path(path):
    parts = tuple(part.casefold() for part in path.parts)
    if not parts:
        return
    name = parts[-1]
    if parts[-2:] == ("assets", "demo.gif"):
        raise ValueError("retired recording path")
    if any(part in PRIVATE_TREES or part.startswith("machunt-scan-") for part in parts):
        raise ValueError("private directory")
    if name in STATE_FILES or UUID_STATE.fullmatch(name) or name.startswith((".machunt-write-", ".machunt-", "machunt_report_", "machunt_summary_")):
        raise ValueError("scan output or comparison state")
    if name in {"report.json", "report.html", "report.txt"} and path != SAMPLE_REPORT:
        raise ValueError("report outside the public example")
    if (name in CREDENTIAL_FILES or name == ".env" or name.startswith(".env.")
            or name.endswith((".env", ".key", ".pem", ".p12", ".pfx", ".jks", ".keystore"))
            or name == ".ds_store" or name.startswith("._")):
        raise ValueError("private configuration, key material or local file metadata")


def check_json(payload):
    try:
        value = json.loads(payload)
    except (UnicodeError, ValueError, RecursionError):
        return
    if not isinstance(value, dict):
        return
    if value.get("tool") == "machunt" and "findings" in value and value.get("isSample") is not True:
        raise ValueError("live scan in a data file")
    snapshot = value.get("snapshot", value)
    if isinstance(snapshot, dict) and {"id", "scannedAt", "modules"}.issubset(snapshot):
        raise ValueError("saved comparison snapshot")


def check_archive(archive, expected_sample):
    count = 0
    sample_found = False
    prefix = None
    with tarfile.open(archive, "r|gz") as source:
        for entry in source:
            path = PurePosixPath(entry.name)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise ValueError("unexpected archive path")
            if prefix is None:
                prefix = path.parts[0]
            if path.parts[0] != prefix:
                raise ValueError("multiple archive roots")
            relative = PurePosixPath(*path.parts[1:])
            check_path(relative)
            if entry.isdir():
                continue
            if not entry.isfile() or not relative.parts:
                raise ValueError("unexpected archive member type")
            with source.extractfile(entry) as contents:
                digest = hashlib.sha256()
                tail = b""
                json_data = bytearray() if relative.suffix.lower() == ".json" else None
                while chunk := contents.read(65536):
                    digest.update(chunk)
                    window = tail + chunk
                    if TOKENS.search(window):
                        raise ValueError("credential or private key material")
                    tail = window[-512:]
                    if json_data is not None:
                        json_data.extend(chunk)
                if json_data is not None:
                    check_json(json_data)
            fingerprint = digest.hexdigest()
            if fingerprint == RETIRED_RECORDING:
                raise ValueError("retired recording content")
            if relative == SAMPLE_REPORT:
                if sample_found or fingerprint != expected_sample:
                    raise ValueError("public example differs from the generated fictional report")
                sample_found = True
            count += 1
    if not sample_found:
        raise ValueError("verified fictional report missing")
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("generated_example", type=Path)
    args = parser.parse_args()
    try:
        expected = hashlib.sha256(args.generated_example.read_bytes()).hexdigest()
        total = check_archive(args.archive, expected)
    except (OSError, tarfile.TarError):
        sys.exit("The source archive or generated fictional report could not be read.")
    except ValueError as error:
        # Logs can be public. Report the category without emitting candidate names or contents.
        sys.exit(f"Source archive privacy check failed: {error}.")
    print(f"Verified public example and checked {total} source archive members.")
