#!/bin/sh
# Run the shared store and UIKit delegate tests without replacing the iOS app.
set -eu
cd "$(dirname "$0")/.."
root="$PWD"
id=${1:?Pass the UDID of an available iOS simulator}
Scripts/build_tailscale.sh
work="$root/.noindex/tmp/ssh-mobile"
mkdir -p "$work"
# The hosted test needs a window scene for SwiftUI to mount the native table.
cat > "$work/SSHMobileHost.swift" <<'HOST'
import SwiftUI

@main struct SSHMobileHost: App {
    var body: some Scene { WindowGroup { Color.clear } }
}
HOST
cat > "$work/project.yml" <<'SPEC'
name: SSHMobile
options:
  deploymentTarget:
    iOS: "18.0"
packages:
  Packages:
    path: ../../../Sources/Packages
targets:
  SSHMobileHost:
    type: application
    platform: iOS
    sources: [SSHMobileHost.swift]
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        PRODUCT_BUNDLE_IDENTIFIER: org.kcssh.validation.sshcatalog.hostedtests
        INFOPLIST_KEY_UIApplicationSceneManifest_Generation: YES
        INFOPLIST_KEY_UILaunchScreen_Generation: YES
        SWIFT_VERSION: "6.0"
        ARCHS: arm64
        SUPPORTED_PLATFORMS: iphonesimulator
        SUPPORTS_MACCATALYST: NO
  SSHClientTests:
    type: bundle.unit-test
    platform: iOS
    sources:
      - ../../../Sources/Packages/Tests/SSHClientTests/RSAClientTests.swift
      - ../../../Sources/Packages/Tests/SSHClientTests/SelectionTests.swift
      - ../../../Sources/Packages/Tests/SSHClientTests/StoreTests.swift
      - ../../../Sources/Packages/Tests/SSHClientTests/TailscaleTests.swift
      - ../../../Sources/Packages/Tests/SSHClientTests/TerminalColorTests.swift
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        SWIFT_ACTIVE_COMPILATION_CONDITIONS: "$(inherited) DEBUG"
        PRODUCT_BUNDLE_IDENTIFIER: org.kcssh.validation.sshcatalog.tests
        SWIFT_VERSION: "6.0"
        ARCHS: arm64
        SUPPORTED_PLATFORMS: iphonesimulator
        SUPPORTS_MACCATALYST: NO
    dependencies:
      - target: SSHMobileHost
      - package: Packages
        product: SSHClient
      - package: Packages
        product: VaultKit
      - package: Packages
        product: CertificateKit
      - package: Packages
        product: SSHProtocolKit
schemes:
  SSHMobile:
    build:
      targets:
        SSHMobileHost: [test]
        SSHClientTests: [test]
    test:
      environmentVariables:
        KCSSH_TEST_SURFACES: "1"
      targets: [SSHClientTests]
SPEC
if [ -n "${KCSSH_TEST_TAILNET:-}" ]; then
    python3 - "$work/project.yml" <<'PY'
import json, os, pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('        KCSSH_TEST_SURFACES:', '        KCSSH_TEST_TAILNET: ' + json.dumps(os.environ['KCSSH_TEST_TAILNET']) + '\n        KCSSH_TEST_SURFACES:'))
PY
fi
xcodegen generate --spec "$work/project.yml"
xcodebuild test -project "$work/SSHMobile.xcodeproj" -scheme SSHMobile \
  -destination "platform=iOS Simulator,id=$id" -derivedDataPath "$root/.noindex/DerivedData" \
  ARCHS=arm64 ENABLE_POINTER_AUTHENTICATION=NO -only-testing:SSHClientTests -parallel-testing-enabled NO
