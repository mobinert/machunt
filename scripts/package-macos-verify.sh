#!/bin/bash
# Verify the downloadable archive on the current architecture. Runs only the fictional example.
set -euo pipefail
if [[ $# != 1 || ! -f "$1" ]]; then
    echo "Usage: $0 MacHunt-VERSION-macOS-universal.zip" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd -P)
archive=$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")
scratch=$(mktemp -d "${TMPDIR:-/tmp}/machunt-verify.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
python3 - "$archive" "$root" <<'PY'
import os
import pathlib
import re
import stat
import sys
import zipfile

expected = {
    "MacHunt.app/Contents/Info.plist",
    "MacHunt.app/Contents/MacOS/MacHuntApp",
    "MacHunt.app/Contents/Helpers/machunt",
    "MacHunt.app/Contents/Resources/MacHunt.icns",
    "MacHunt.app/Contents/_CodeSignature/CodeResources",
}
directories = {str(parent) for name in expected for parent in pathlib.PurePosixPath(name).parents}
with zipfile.ZipFile(sys.argv[1]) as archive:
    files = []
    for entry in archive.infolist():
        if entry.is_dir():
            if entry.filename.rstrip("/") not in directories:
                raise SystemExit("Unexpected directory in MacHunt ZIP.")
            continue
        if stat.S_ISLNK(entry.external_attr >> 16):
            raise SystemExit("Unexpected symlink in MacHunt ZIP.")
        files.append(entry.filename)
    if sorted(files) != sorted(expected):
        raise SystemExit("MacHunt ZIP does not match the public file allowlist.")
    local_prefixes = [os.fsencode(path.rstrip("/") + "/") for path in (sys.argv[2], os.path.expanduser("~"))]
    for filename in expected:
        payload = archive.read(filename)
        if any(len(prefix) > 1 and prefix in payload for prefix in local_prefixes):
            raise SystemExit("A local build path was embedded in the release.")
        # These are fixed input paths in the scanner. Every other absolute user home is unexpected.
        for name in re.findall(rb"/Users/([A-Za-z0-9._-]+)(?:/|\x00)", payload):
            if name not in {b"Shared", b"example"}:
                raise SystemExit("An unexpected user home path was embedded in the release.")
PY
ditto -x -k --norsrc --noextattr --noqtn "$archive" "$scratch"
app="$scratch/MacHunt.app"
codesign --verify --deep --strict --all-architectures --verbose=1 "$app"
for binary in "$app/Contents/MacOS/MacHuntApp" "$app/Contents/Helpers/machunt"; do
    archs=$(/usr/bin/xcrun lipo -archs "$binary")
    case "$archs" in
        "arm64 x86_64"|"x86_64 arm64") ;;
        *) echo "Expected Intel and Apple Silicon executable slices." >&2; exit 1 ;;
    esac
    entitlements="$scratch/entitlements.plist"
    codesign -d --entitlements - --xml "$binary" > "$entitlements" 2>/dev/null
    python3 - "$entitlements" <<'PY'
import pathlib
import plistlib
import sys

data = pathlib.Path(sys.argv[1]).read_bytes()
if data and plistlib.loads(data):
    raise SystemExit("Unexpected entitlement in release executable.")
PY
    for arch in arm64 x86_64; do
        /usr/bin/xcrun vtool -arch "$arch" -show-build "$binary" | awk '
            $1 == "platform" && $2 == "MACOS" { platform = 1 }
            $1 == "minos" && $2 ~ /^15[.]0([.]0)?$/ { minimum = 1 }
            END { exit !(platform && minimum) }'
    done
done
version=$("$app/Contents/Helpers/machunt" --version)
expected="MacHunt-${version#machunt v}-macOS-universal.zip"
[[ $(basename "$archive") == "$expected" ]]
"$app/Contents/MacOS/MacHuntApp" --smoke-demo "$scratch/example"
python3 - "$scratch/example" <<'PY'
import json
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
report = json.loads((directory / "report.json").read_text())
assert report["isSample"] is True
assert len(report["findings"]) == 1
evidence = report["findings"][0]["evidence"]
assert evidence["oldTeam"] == "DEMO-SHELF" and evidence["newTeam"] == "DEMO-IMPORT"
assert "DEMO-IMPORT" in (directory / "report.html").read_text()
assert "DEMO-SHELF" in (directory / "report.txt").read_text()
PY
echo "Verified $version on $(uname -m)."
