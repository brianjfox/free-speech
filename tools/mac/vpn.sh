#!/bin/sh
# Builds the Mac VPN application: the client core as a static library,
# then the application and its packet tunnel extension around it, signed
# for development by the team named in clients/macos/project.yml.
#
# Needs Rust, Xcode, and xcodegen. The result is
#   target/xcode/Build/Products/Debug/Free Speech VPN.app
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
MACOSX_DEPLOYMENT_TARGET=14.0 cargo build --release -p fsp-ffi
cd clients/macos
xcodegen --quiet
xcodebuild -project FreeSpeechVPN.xcodeproj -scheme FreeSpeechVPN -configuration Debug \
    -allowProvisioningUpdates -allowProvisioningDeviceRegistration \
    -derivedDataPath "$root/target/xcode" build | grep -E "error|warning: |BUILD" || true
