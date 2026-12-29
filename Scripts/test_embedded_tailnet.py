#!/usr/bin/env python3
"""Run the real SDK against a short-lived local tailnet without user accounts."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent.parent
cache = root / ".noindex"
work = cache / "tmp/tailscale"
control = cache / "ssh/tail-control"
control.parent.mkdir(parents=True, exist_ok=True)
subprocess.run(["Scripts/build_tailscale.sh"], cwd=root, check=True)
env = dict(os.environ, GOCACHE=str(cache / "Go/build"), GOMODCACHE=str(cache / "Go/pkg/mod"))
subprocess.run(["go", "test", "-c", "-tags", "ts_omit_logtail", "-o", control,
                root / "Scripts/Tailscale/fixture/control_test.go"], cwd=work, env=env, check=True)
if len(sys.argv) == 1:
    env["KCSSH_TAIL_CONTROL"] = str(control)
    subprocess.run(["swift", "test", "--package-path", "Sources/Packages",
                    "--scratch-path", cache / "SwiftPM-Packages", "--no-parallel",
                    "--filter", "TailscaleTests"], cwd=root, env=env, check=True)
else:
    with tempfile.TemporaryDirectory(dir=cache / "tmp") as directory:
        proc = subprocess.Popen([control, "-test.run", "TestTailnet", "-test.timeout", "180s"],
                                stdout=subprocess.PIPE, text=True, env={"HOME":directory,"TMPDIR":directory})
        try:
            line = proc.stdout.readline().strip()
            if not line.startswith("http://127.0.0.1:"):
                raise RuntimeError("test control server did not start")
            env["KCSSH_TEST_TAILNET"] = line
            run = subprocess.run(["sh", "Scripts/test_ssh_mobile.sh", sys.argv[1]], cwd=root, env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            print(run.stdout)
            run.check_returncode()
            if "embeddedSSH() passed" not in run.stdout:
                raise RuntimeError("embeddedSSH did not run")
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait()
