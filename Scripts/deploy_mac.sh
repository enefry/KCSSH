#!/bin/bash
set -euo pipefail

mode=${1:-}
target="/Applications/KCSSH.app"
case "$mode" in
    -h|--help)
        echo "Usage: $0 [--export-only|--resume]"
        echo "Archive, export with Developer ID, notarize, staple and restart $target."
        echo "Defaults to the account signed in to Xcode. For notarytool, set NOTARY_PROFILE"
        echo "or set NOTARY_KEY_ID and NOTARY_ISSUER_ID for an App Store Connect team key."
        echo "--resume retries export and installation of the last Xcode submission."
        echo "--export-only stops before notarization and installation."
        exit 0 ;;
    ""|--export-only|--resume) ;;
    *) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
esac
if (( $# > 1 )); then echo "Expected at most one option" >&2; exit 2; fi

cd "$(dirname "$0")/.."
output="$PWD/.noindex/artifacts/build/mac"
logs="$PWD/.noindex/logs"
mkdir -p "$logs" .noindex/tmp
exec 9>.noindex/deploy-mac.lock
lockf -t 0 9 || { echo "Another Mac deployment is running" >&2; exit 1; }

archive="$output/KCSSHMac.xcarchive"
result="$logs/KCSSHMac-notary.json"
destination=upload
if [[ $mode == --export-only ]]; then
    destination=export
elif [[ $mode != --resume && -n ${NOTARY_PROFILE:-}${NOTARY_KEY_ID:-}${NOTARY_ISSUER_ID:-} ]]; then
    destination=export
    if [[ -n ${NOTARY_PROFILE:-} ]]; then
        auth=(--keychain-profile "$NOTARY_PROFILE")
    else
        : "${NOTARY_KEY_ID:?Set NOTARY_KEY_ID for the team API key}"
        : "${NOTARY_ISSUER_ID:?Set NOTARY_ISSUER_ID for the team API key}"
        key="$HOME/.appstoreconnect/private_keys/AuthKey_${NOTARY_KEY_ID}.p8"
        auth=(--key "$key" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID")
    fi
    xcrun notarytool history "${auth[@]}" >/dev/null
fi

work=$(mktemp -d "$PWD/.noindex/tmp/deploy-mac.XXXXXX")
trap 'rm -rf "$work"' EXIT
app="$work/export/KCSSH.app"
if [[ $mode != --resume ]]; then
    Scripts/build.sh mac --archive-only
    options="$work/ExportOptions.plist"
    plutil -create xml1 "$options"
    plutil -insert method -string developer-id "$options"
    plutil -insert signingStyle -string automatic "$options"
    plutil -insert destination -string "$destination" "$options"
    echo "Developer ID distribution ($destination)..."
    TMPDIR="$work/" xcodebuild -exportArchive -archivePath "$archive" \
        -exportOptionsPlist "$options" -exportPath "$work/$destination" -allowProvisioningUpdates \
        2>&1 | tee "$logs/KCSSHMac-$destination.log"
fi

if [[ $destination == upload ]]; then
    # Xcode keeps the submitted Developer ID app and its ticket in the archive.
    if [[ $mode == --resume && ! -d $archive/Submissions ]]; then
        echo "No Xcode submission found in $archive" >&2
        exit 1
    fi
    echo "Waiting for Apple to notarize KCSSH..."
    deadline=$((SECONDS + 3600))
    while true; do
        exported=false
        if TMPDIR="$work/" xcodebuild -exportNotarizedApp -archivePath "$archive" \
            -exportPath "$work/export" 2>&1 | tee "$logs/KCSSHMac-notary.log" && [[ -d $app ]]; then
            exported=true
        fi
        for report in "$archive"/Submissions/*/notarization-log.json; do
            [[ -f $report ]] || continue
            cp "$report" "$result"
            if [[ $(plutil -extract status raw "$report") != Accepted ]]; then
                echo "Notarization failed. Check $result" >&2
                exit 1
            fi
        done
        if [[ $exported == true ]]; then break; fi
        if (( SECONDS >= deadline )) || grep -Eiq 'invalid|reject|notarization failed|no accounts|sign in|not logged in|not been uploaded' "$logs/KCSSHMac-notary.log"; then
            echo "Export stopped. After resolving the issue, retry with $0 --resume" >&2
            exit 1
        fi
        sleep 20
    done
fi

python3 Scripts/verify_keychain_groups.py "$app"
signature=$(codesign -dv --verbose=4 "$app" 2>&1)
if [[ $signature != *"Authority=Developer ID Application:"* || $signature != *"(runtime)"* ]]; then
    echo "Expected a Developer ID Application signature with Hardened Runtime" >&2
    exit 1
fi
if [[ $destination == export ]]; then
    ditto -c -k --keepParent "$app" "$work/KCSSH.zip"
    if [[ $mode == --export-only ]]; then
        mv "$work/KCSSH.zip" "$output/KCSSH-DeveloperID.zip"
        echo "Exported $output/KCSSH-DeveloperID.zip"
        exit 0
    fi

    echo "Submitting KCSSH via notarytool..."
    if ! xcrun notarytool submit "$work/KCSSH.zip" "${auth[@]}" \
        --wait --output-format json >"$result" || [[ $(plutil -extract status raw "$result") != Accepted ]]; then
        cat "$result" >&2
        if id=$(plutil -extract id raw "$result" 2>/dev/null); then
            xcrun notarytool log "$id" "${auth[@]}" | tee "$logs/KCSSHMac-notary-log.json" >&2
        fi
        exit 1
    fi
    xcrun stapler staple "$app" || { sleep 10; xcrun stapler staple "$app"; }
fi
xcrun stapler validate "$app"
spctl --assess --type execute --verbose=2 "$app"
ditto -c -k --keepParent "$app" "$work/stapled.zip"
mv "$work/stapled.zip" "$output/KCSSH-notarized.zip"

# Stage on the destination volume so the old and new bundles can be swapped atomically.
mkdir -p "$(dirname "$target")"
stage=$(mktemp -d "$(dirname "$target")/.KCSSH.XXXXXX")
trap 'rm -rf "$work" "$stage"' EXIT
ditto "$app" "$stage/KCSSH.app"
python3 Scripts/verify_keychain_groups.py "$stage/KCSSH.app"
xcrun stapler validate "$stage/KCSSH.app"

# After a swap the stage can contain the old app. Preserve it on interrupted installs.
trap 'rm -rf "$work"' EXIT
echo "Installing ${target}..."
xcrun swift -module-cache-path "$PWD/.noindex/tmp/ModuleCache" - "$stage/KCSSH.app" "$target" <<'SWIFT'
import AppKit

let source = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let target = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
let files = FileManager.default
func fail(_ message: String, preserveBackup: Bool = false) -> Never {
    fputs("\(message)\n", stderr)
    if preserveBackup {
        fputs("Backup path: \(source.path)\n", stderr)
    } else {
        try? files.removeItem(at: source)
        _ = rmdir(source.deletingLastPathComponent().path)
    }
    exit(1)
}
guard let id = Bundle(url: source)?.bundleIdentifier else { fail("Missing bundle ID") }
let replacing = files.fileExists(atPath: target.path)
guard !replacing || (target.resolvingSymlinksInPath() == target && Bundle(url: target)?.bundleIdentifier == id)
else { fail("Refusing to replace a symlink or a different application") }

func waitUntil(_ condition: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(20)
    while !condition() {
        if Date() >= deadline { return false }
        RunLoop.current.run(until: Date().addingTimeInterval(0.1))
    }
    return true
}
func running() -> [NSRunningApplication] {
    NSRunningApplication.runningApplications(withBundleIdentifier: id).filter { !$0.isTerminated }
}
func launch(_ url: URL) -> Bool {
    var started: NSRunningApplication?
    var failed = false
    NSWorkspace.shared.openApplication(at: url, configuration: .init()) { app, error in
        started = app
        failed = error != nil
    }
    guard waitUntil({ failed || started?.isTerminated == true || started?.isFinishedLaunching == true }),
          !failed else { return false }
    RunLoop.current.run(until: Date().addingTimeInterval(1))
    return started?.bundleURL?.standardizedFileURL == url.standardizedFileURL &&
        started?.isFinishedLaunching == true && started?.isTerminated == false
}

// KCSSH rejects a second instance, even if the first runs from a versioned .app.
let previous = running()
let previousURL = previous.first?.bundleURL
for app in previous { app.terminate() }
guard waitUntil({ running().isEmpty }) else { fail("KCSSH did not quit. Installation cancelled.") }

let flags = UInt32(replacing ? RENAME_SWAP : RENAME_EXCL)
if renamex_np(source.path, target.path, flags) != 0 {
    let reason = String(cString: strerror(errno))
    if let previousURL { _ = launch(previousURL) }
    fail("Could not install KCSSH: \(reason)")
}
if !launch(target) {
    for app in running() where app.bundleURL == target { app.terminate() }
    guard waitUntil({ running().isEmpty }), renamex_np(target.path, source.path, flags) == 0
    else { fail("Automatic rollback failed. Check the staged app before retrying.", preserveBackup: true) }
    if let previousURL { _ = launch(previousURL) }
    fail("KCSSH failed to launch. Reverted the installation.")
}
SWIFT
rm -rf "$stage"
echo "Started $target. Notarized ZIP: $output/KCSSH-notarized.zip"
