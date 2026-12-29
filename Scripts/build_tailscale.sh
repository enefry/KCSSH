#!/bin/bash
# Build the official Swift framework including libtailscale, for Apple Silicon.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
rev=6e39932dde8ba75d13a79281cb0792d78e74e79f
repo="$root/.noindex/libtailscale"
work="$root/.noindex/tmp/tailscale"
vendor="$root/Sources/Packages/Vendor"
output="$vendor/TailscaleKit.xcframework"
derived="$root/.noindex/DerivedData"
if [[ $(git worktree list --porcelain | grep -c '^worktree ') -gt 1 ]]; then
    name=$(basename "$root")
    derived="$derived/${name//[^a-zA-Z0-9._-]/_}"
fi
mkdir -p "$work" "$vendor" "$root/.noindex/logs"
stamp=$({ xcodebuild -version; shasum -a 256 Scripts/build_tailscale.sh Scripts/Tailscale/*.go Scripts/Tailscale/core.sum; } | shasum -a 256 | cut -d' ' -f1)
if [[ -f "$output/Info.plist" && -f "$work/version" && $(cat "$work/version") == "$stamp" && -f "$work/ts-module/tsnet/kcssh_peer.go" ]]; then
    exit 0
fi
export GOCACHE="$root/.noindex/Go/build" GOMODCACHE="$root/.noindex/Go/pkg/mod"
if [[ ! -d "$repo/.git" ]]; then
    git clone --no-checkout --depth 1 https://github.com/tailscale/libtailscale.git "$repo"
fi
git -C "$repo" cat-file -e "$rev^{commit}" 2>/dev/null || git -C "$repo" fetch --depth 1 origin "$rev"
git -C "$repo" archive "$rev" | tar -x -C "$work"
cp Scripts/Tailscale/bridge.go "$work/kcssh.go"
cd "$work"
# Override libtailscale's older core and the two indirect dependencies it raises.
go mod edit \
    -require=tailscale.com@v1.106.8 \
    -require=github.com/creack/pty@v1.1.25-0.20260601142114-9246436fffe8 \
    -require=github.com/tailscale/wireguard-go@v0.0.0-20261204003109-5d2f71d36889
cat "$root/Scripts/Tailscale/core.sum" >> go.sum
go mod download tailscale.com
# Keep the Go module cache pristine. Never log the browser login URL.
python3 - <<'PY'
import pathlib

source = pathlib.Path("tailscale.go")
s = source.read_text()
assert s.count("s: &tsnet.Server{}") == 1
s = s.replace("s: &tsnet.Server{}", "s: &tsnet.Server{UserLogf: logger.Discard}")
# A reused client fd must not overwrite another connection's cleanup entry.
s = s.replace("conns.m[fdC]", "conns.m[C.int(fds[1])]").replace("delete(conns.m, fdC)", "delete(conns.m, C.int(fds[1]))")
source.write_text(s)
PY
module=$(go list -m -f '{{.Dir}}' tailscale.com)
mkdir -p ts-module
rsync -a --chmod=u+w --delete "$module/" ts-module/
cp "$root/Scripts/Tailscale/peer.go" ts-module/tsnet/kcssh_peer.go
go mod edit -replace=tailscale.com=./ts-module
# Interactive enrollment only. Do not pick up credentials from the launching shell.
python3 - <<'PY'
from pathlib import Path
path = Path("ts-module/tsnet/tsnet.go")
source = path.read_text()
assert source.count("authKey, err := s.resolveAuthKey()") == 1
start = source.index("authKey, err := s.resolveAuthKey()")
end = source.index("err = lb.Start(", start)
path.write_text(source[:start] + "authKey := s.AuthKey\n\t" + source[end:])
PY
cat >> swift/TailscaleKit/TailscaleKit.h <<'HEADER'

extern int kcssh_dial_peer(int sd, const char *address);
extern int kcssh_logout(int sd);
HEADER
export CGO_ENABLED=1 GOARCH=arm64
build_go() {
    go build -mod=readonly -trimpath -tags ts_omit_logtail \
        -ldflags="-s -w" -buildmode=c-archive -o "$1" .
}
MACOSX_DEPLOYMENT_TARGET=15.0 CGO_CFLAGS="-mmacos-version-min=15.0" CGO_LDFLAGS="-mmacos-version-min=15.0" build_go libtailscale.a
GOOS=ios CC="$work/swift/script/clangwrap-ios.sh" build_go libtailscale_ios.a
GOOS=ios CC="$work/swift/script/clangwrap-ios-sim-arm.sh" build_go libtailscale_ios_sim.a
products="$work/products"
frameworks=()
build_kit() {
    xcodebuild build -project swift/TailscaleKit.xcodeproj -scheme "TailscaleKit ($1)" \
        -derivedDataPath "$derived" -configuration Release -destination "$2" \
        CONFIGURATION_BUILD_DIR="$products/Release$3" \
        CODE_SIGNING_ALLOWED=NO ARCHS=arm64 ONLY_ACTIVE_ARCH=YES IPHONEOS_DEPLOYMENT_TARGET=18.0 \
        MACOSX_DEPLOYMENT_TARGET=15.0 ENABLE_POINTER_AUTHENTICATION=NO \
        > "$root/.noindex/logs/tailscalekit-$1.log" 2>&1 || {
            tail -45 "$root/.noindex/logs/tailscalekit-$1.log"; exit 1;
        }
    frameworks+=(-framework "$products/Release$3/TailscaleKit.framework")
}
build_kit macOS 'platform=macOS,arch=arm64' ''
build_kit iOS 'generic/platform=iOS' '-iphoneos'
build_kit Simulator 'generic/platform=iOS Simulator' '-iphonesimulator'
# Xcode builds *all* Swift packages for arm64e when the XPC services request
# pointer authentication. Only the arm64 apps link this SDK. Emit a second
# Swift interface from the same sources for type checking those package builds.
emit_interface() {
    local dir="$products/Release$1" target="arm64e-apple-$2"
    local tmp="$work/interfaces/$3"
    mkdir -p "$tmp"
    xcrun swiftc -parse-as-library -emit-module -module-name TailscaleKit \
        -swift-version 6 -enable-library-evolution -O -target "$target$4" \
        -sdk "$(xcrun --sdk "$3" --show-sdk-path)" -import-underlying-module -F "$dir" \
        -module-cache-path "$derived/ModuleCache.noindex" \
        -emit-module-path "$tmp/$target.swiftmodule" \
        -emit-module-interface-path "$tmp/$target.swiftinterface" \
        swift/TailscaleKit/*.swift swift/TailscaleKit/LocalAPI/*.swift
    cp "$tmp/$target"*.swiftinterface "$dir/TailscaleKit.framework/Modules/TailscaleKit.swiftmodule/"
}
emit_interface '' macos macosx 15.0
emit_interface '-iphoneos' ios iphoneos 18.0
# Stage outside the package so a failed build leaves the last SDK in place.
python3 - "$output" "${frameworks[@]}" <<'PY'
import pathlib, subprocess, sys, tempfile
with tempfile.TemporaryDirectory(dir=".") as temp:
    staged = pathlib.Path(temp).resolve() / "TailscaleKit.xcframework"
    subprocess.run(["xcodebuild", "-create-xcframework", *sys.argv[2:], "-output", staged], check=True)
    subprocess.run(["rsync", "-a", "--delete", str(staged)+"/", sys.argv[1]+"/"], check=True)
PY
echo "$stamp" > version
