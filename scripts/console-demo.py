#!/usr/bin/env python3
"""Open a local browser console for four gateways in a private Linux network."""
import argparse
import os
from pathlib import Path
import shlex
import shutil
import socket
import tempfile


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8090, help="browser port on 127.0.0.1 (0 chooses a free port)")
    parser.add_argument("--bin-dir", type=Path, default=root / "bin", help="directory containing the five built programs")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    programs = args.bin_dir.resolve()
    roles = ("sgw-c", "sgw-u", "pgw-c", "pgw-u")
    for name in ("hyperion-gateway-ui", *roles):
        if not os.access(programs / name, os.X_OK):
            parser.exit(1, f"Missing executable {programs / name}. Build the gateway and console first.\n")
    if not shutil.which("unshare") or not shutil.which("ip") or not Path("/dev/net/tun").exists():
        parser.exit(1, "The demo requires Linux with unshare, ip and /dev/net/tun.\n")

    os.umask(0o077)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind(("127.0.0.1", args.port))
            listener.listen()
        except OSError as exc:
            parser.exit(1, f"Could not open the local console port: {exc}. Try --port 0.\n")
        directory = Path(tempfile.mkdtemp(prefix="hyperion-gateway-demo-"))
        configs, state = directory / "config", directory / "state"
        configs.mkdir()
        state.mkdir()
        for role in roles:
            shutil.copyfile(root / "configs/single-host" / (role + ".yaml"), configs / (role + ".yaml"))
        print(f"Browser: http://127.0.0.1:{listener.getsockname()[1]}/", flush=True)
        print(f"Password file (created during startup): {state / 'admin-password'}", flush=True)
        print(f"Read the password in a second terminal: cat {shlex.quote(str(state / 'admin-password'))}", flush=True)
        print(f"Private configuration and logs: {directory}", flush=True)
        print("Leave this terminal open. Press Ctrl+C to stop the demo.", flush=True)
        listener.set_inheritable(True)
        os.execvp("unshare", [
            "unshare", "--user", "--map-root-user", "--net", "--", str(programs / "hyperion-gateway-ui"),
            "-demo", "-listen-fd", str(listener.fileno()), "-bin-dir", str(programs),
            "-config-dir", str(configs), "-state-dir", str(state)
        ])


if __name__ == "__main__":
    main()
