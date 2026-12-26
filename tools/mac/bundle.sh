#!/bin/sh
# Builds the two Mac applications into target/mac/:
#
#   Free Speech Server.app   the menu bar application, with peddlerd and
#                            peddlerctl inside it
#   Free Speech.app          the menu bar application, with speech inside it
#
# Needs Rust and the Swift that comes with Xcode. The applications are
# signed ad hoc, which lets them run on the Mac that built them. To give
# them to anyone else they must be signed with a Developer ID and
# notarized: set SIGN_IDENTITY to the identity's name, and notarize the
# result yourself.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
out="$root/target/mac"
identity="${SIGN_IDENTITY:--}"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)

cd "$root"
cargo build --release -p peddlerd -p peddlerctl -p speech

# bundle <name> <package directory> <product> <identifier> <helper>...
bundle() {
    name=$1 package=$2 product=$3 identifier=$4
    shift 4
    swift build --package-path "$package" -c release --product "$product"
    built=$(swift build --package-path "$package" -c release --show-bin-path)

    app="$out/$name.app"
    rm -rf "$app"
    mkdir -p "$app/Contents/MacOS"
    cp "$built/$product" "$app/Contents/MacOS/$product"
    for helper in "$@"; do
        cp "$root/target/release/$helper" "$app/Contents/MacOS/$helper"
    done
    cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleExecutable</key><string>$product</string>
    <key>CFBundleIdentifier</key><string>$identifier</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>$name</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$version</string>
    <key>CFBundleVersion</key><string>$version</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>LSUIElement</key><true/>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
    plutil -lint "$app/Contents/Info.plist" > /dev/null
    for helper in "$@"; do
        codesign --force --sign "$identity" --options runtime "$app/Contents/MacOS/$helper"
    done
    codesign --force --sign "$identity" --options runtime "$app"
    codesign --verify --deep --strict "$app"
    echo "built $app"
}

# The identifiers are placeholders, like the name.
bundle "Free Speech Server" "$root/server/macos/App" FreeSpeechServer \
    com.github.brianjfox.free-speech.server peddlerd peddlerctl
bundle "Free Speech" "$root/clients/macos/App" FreeSpeech \
    com.github.brianjfox.free-speech.client speech
