"""Package only unsigned Xcode archives. Leave signed products untouched."""

import plistlib
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def signature(binary):
    return subprocess.run(["codesign", "-dv", binary], stderr=subprocess.PIPE, text=True).stderr


def package(app, output):
    mac = app.name == "KCSSH.app"
    info = app / ("Contents/Info.plist" if mac else "Info.plist")
    expected = "com.example.kcssh." + ("SecretAgent" if mac else "Host")
    if plistlib.loads(info.read_bytes())["CFBundleIdentifier"] != expected:
        raise SystemExit("Unexpected unsigned bundle identifier")
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        root = Path(temp)
        payload = root if mac else root / "Payload"
        staged = payload / app.name
        run("ditto", "--noextattr", "--norsrc", app, staged)
        binaries = []
        for path in staged.rglob("*"):
            if path.name == "_CodeSignature" or path.suffix in (".mobileprovision", ".provisionprofile"):
                raise SystemExit(f"Unexpected signing material: {path.name}")
            if path.is_symlink() or not path.is_file() or not path.stat().st_mode & 0o111:
                continue
            if "Mach-O" not in run("file", "-b", path):
                continue
            # Strip the linker's debug map, which contains absolute build paths.
            run("xcrun", "strip", "-S", path)
            # Apple Silicon's linker adds ad-hoc signatures even with signing disabled.
            if "Signature=adhoc" in signature(path):
                run("codesign", "--remove-signature", path)
            if "not signed at all" not in signature(path):
                raise SystemExit(f"Unexpected signature on {path.name}")
            if "arm64" not in run("lipo", "-archs", path).split():
                raise SystemExit(f"Missing arm64 slice in {path.name}")
            if bytes(Path.cwd()) + b"/" in path.read_bytes():
                raise SystemExit(f"Local checkout path embedded in {path.name}")
            binaries.append(path)
        main = staged / ("Contents/MacOS/KCSSH" if mac else "KCSSHiOS")
        if main not in binaries or not any(p.name == "TailscaleKit" for p in binaries):
            raise SystemExit("Missing main executable or TailscaleKit")
        if mac and sum(".xpc/" in p.as_posix() for p in binaries) != 4:
            raise SystemExit("Expected four XPC executables")
        archive = root / output.name
        run("ditto", "-c", "-k", "--keepParent", "--norsrc", "--noextattr", staged if mac else payload, archive)
        with ZipFile(archive) as z:
            if z.testzip():
                raise SystemExit("Invalid package CRC")
            for binary in binaries:
                entry = z.getinfo(binary.relative_to(root).as_posix())
                if not (entry.external_attr >> 16) & 0o111:
                    raise SystemExit(f"Missing executable permissions on {entry.filename}")
        archive.replace(output)
        print(f"PASS {output.name}: {len(binaries)} unsigned arm64 binaries")


if __name__ == "__main__":
    package(Path(sys.argv[1]), Path(sys.argv[2]))
