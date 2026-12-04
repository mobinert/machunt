#!/bin/bash
# Build a universal MacHunt.app and its downloadable ZIP from a clean source checkout.
# Usage: ./scripts/package-macos.sh /path/to/new-output-directory
set -euo pipefail
if [[ $# != 1 || -z "$1" || -e "$1" ]]; then
    echo "Usage: $0 NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd -P)
mkdir -p "$(dirname "$1")"
output=$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")
scratch=$(mktemp -d "${TMPDIR:-/tmp}/machunt-package.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
stage=$(mktemp -d "$(dirname "$output")/.machunt-delivery.XXXXXXXX")
trap 'rm -rf "$scratch" "$stage"' EXIT
app="$stage/MacHunt.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"
cd "$root"

for arch in arm64 x86_64; do
    flags=(-c release --triple "$arch-apple-macosx15.0" --scratch-path "$scratch/$arch")
    # Swift's diagnostics can embed source paths in a binary, even after debug symbols are stripped.
    for path in "$root" "$scratch"; do
        flags+=(-Xswiftc -file-prefix-map -Xswiftc "$path=/MacHuntSource")
        flags+=(-Xswiftc -debug-prefix-map -Xswiftc "$path=/MacHuntSource")
    done
    swift build "${flags[@]}" --product machunt
    swift build "${flags[@]}" --product MacHuntApp
    bin_dir=$(swift build "${flags[@]}" --show-bin-path)
    mkdir "$scratch/$arch/slices"
    for name in machunt MacHuntApp; do
        binary="$scratch/$arch/slices/$name"
        cp "$bin_dir/$name" "$binary"
        # Remove local and debug symbols before constructing the transferable binaries.
        /usr/bin/xcrun strip -S -x "$binary"
        [[ $(/usr/bin/xcrun lipo -archs "$binary") == "$arch" ]]
    done
done

bundle_binary() {
    local name=$1 destination=$2
    /usr/bin/xcrun lipo -create "$scratch/arm64/slices/$name" "$scratch/x86_64/slices/$name" -output "$destination"
    chmod 755 "$destination"
}
bundle_binary machunt "$app/Contents/Helpers/machunt"
bundle_binary MacHuntApp "$app/Contents/MacOS/MacHuntApp"
cp "$root/Resources/MacHunt.icns" "$app/Contents/Resources/MacHunt.icns"

# Sign the helper first, so arm64 can launch it and so the app seal records its final signature.
codesign --force --sign - --timestamp=none --identifier org.mobinert.MacHunt.cli "$app/Contents/Helpers/machunt"
version=$("$app/Contents/Helpers/machunt" --version)
version=${version#machunt v}
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]]; then
    echo "Unexpected CLI release version." >&2
    exit 1
fi
short_version=${version%%-*}
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
    <key>CFBundleIdentifier</key><string>org.mobinert.MacHunt</string>
    <key>CFBundleExecutable</key><string>MacHuntApp</string>
    <key>CFBundleName</key><string>MacHunt</string>
    <key>CFBundleDisplayName</key><string>MacHunt</string>
    <key>CFBundleIconFile</key><string>MacHunt.icns</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleShortVersionString</key><string>$short_version</string>
    <key>CFBundleVersion</key><string>302</string>
    <key>LSMinimumSystemVersion</key><string>15.0</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
plutil -lint "$app/Contents/Info.plist"
codesign --force --sign - --timestamp=none "$app"
codesign --verify --deep --strict --all-architectures "$app"
archive="MacHunt-$version-macOS-universal.zip"
ditto -c -k --norsrc --noextattr --noqtn --keepParent "$app" "$stage/$archive"
(cd "$stage" && shasum -a 256 "$archive" > SHA256SUMS)
"$root/scripts/package-macos-verify.sh" "$stage/$archive"
# A partially built package is never mistaken for a finished download.
python3 - "$stage" "$output" <<'PYTHON'
import os
import sys

os.rename(sys.argv[1], sys.argv[2])
PYTHON
echo "Created $output/$archive"
