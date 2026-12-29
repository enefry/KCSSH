"""Exercise a signed KCSSH_SIGNED_CHECKS Debug build against the isolated Go loopback peer."""
import argparse
from contextlib import closing, contextmanager
import mmap
from pathlib import Path
import socket
import subprocess


def has_tunnel_check(path):
    if not path.is_file() or not path.stat().st_size:
        return False
    with path.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as image:
        return image.find(b"PASS disconnect and rebind") != -1


@contextmanager
def process(*args):
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()


def read(sock, count):
    result = bytearray()
    while len(result) < count:
        data = sock.recv(count - len(result))
        if not data:
            raise EOFError("unexpected local disconnect")
        result.extend(data)
    return result


def connect(sock):
    sock.sendall(b"\x05\x01\x00")
    if read(sock, 2) != b"\x05\x00":
        raise ValueError("unexpected local authentication")
    sock.sendall(b"\x05\x01\x00\x03\x0fexample.invalid\x00\x16")
    if read(sock, 10) != b"\x05\x00\x00\x01" + bytes(6):
        raise ValueError("local CONNECT failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    binary = args.app / "Contents/MacOS/KCSSH"
    # A regular app ignores --check-tunnel and never writes READY.
    if not any(has_tunnel_check(path) for path in (binary, binary.with_suffix(".debug.dylib"))):
        parser.error("Build KCSSHMac Debug with KCSSH_SIGNED_CHECKS first.")
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--deep", args.app], check=True)
    with process(args.fixture, "password", "--tunnel") as peer:
        port, fingerprint = peer.stdout.readline().split()
        with process(binary, "--check-tunnel", port, fingerprint) as app:
            ready = app.stdout.readline().split()
            if len(ready) != 2 or ready[0] != "READY":
                raise ValueError("signed app did not start the tunnel")
            address = ("127.0.0.1", int(ready[1]))
            listeners = subprocess.check_output(
                ["/usr/sbin/lsof", "-nP", "-a", "-p", str(app.pid), "-iTCP", "-sTCP:LISTEN", "-Fn"],
                text=True,
            )
            if [line for line in listeners.splitlines() if line.startswith("n")] != ["n127.0.0.1:" + ready[1]]:
                raise ValueError("unexpected listener address")
            with closing(socket.create_connection(address, 3)) as a, closing(socket.create_connection(address, 3)) as b:
                connect(a)
                connect(b)
                a.sendall(b"first")
                b.sendall(b"second")
                if read(b, 6) != b"second" or read(a, 5) != b"first":
                    raise ValueError("unexpected relay response")
                print("PASS signed sandbox loopback only, two independent clients")
                peer.terminate()
                peer.wait(timeout=3)
            result = app.stdout.readline().strip()
            if result != "PASS disconnect and rebind" or app.wait(timeout=5) != 0:
                raise ValueError(result)
            print(result)


if __name__ == "__main__":
    main()
