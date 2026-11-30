"""Run Sameish on another machine over SSH, without installing it there.

The local package (stdlib-only) is zipped in memory and streamed over ssh's
stdin into a temporary directory on the remote host, run with the remote
python3, and removed. Uses the user's normal OpenSSH configuration (aliases,
keys, jump hosts, host-key verification). No agent forwarding, no shell
interpolation of local data: the remote command is a fixed string.
"""

from __future__ import annotations

import io
import json
import re
import shlex
import subprocess
import zipfile
from pathlib import Path
from typing import Any

PACKAGE_DIR = Path(__file__).parent
MAX_OUTPUT = 64 * 1024 * 1024



def remote_command(args: list[str]) -> str:
    """Fixed remote shell command: unpack the payload to a temp dir, run it, clean up."""
    run = " ".join(shlex.quote(a) for a in args)
    script = (
        'd=$(mktemp -d) || exit 97; '
        f'cat > "$d/sameish.pyz" && python3 "$d/sameish.pyz" {run}; '
        'rc=$?; rm -rf "$d"; exit $rc'
    )
    return "sh -c " + shlex.quote(script)


_HOST = re.compile(r"^[A-Za-z0-9_.@:\[\]%-]+$")


class TransportError(RuntimeError):
    pass


def build_zipapp(payload: bytes | None = None) -> bytes:
    """Zip the package for the remote side. A request payload, if any, travels inside the
    archive (as payload.json) so the helper's stdin stays free."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if payload is not None:
            zf.writestr("payload.json", payload)
        for path in sorted(PACKAGE_DIR.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            zf.write(path, Path("sameish") / path.relative_to(PACKAGE_DIR))
        zf.writestr("__main__.py", "import sys\nfrom sameish.cli import main\nsys.exit(main())\n")
    return buf.getvalue()


def valid_host(host: str) -> bool:
    return bool(_HOST.match(host)) and not host.startswith("-")


def run_remote(host: str, args: list[str], ssh: str = "ssh", timeout: float = 600.0,
               payload: bytes | None = None) -> bytes:
    if not valid_host(host):
        raise TransportError(f"not a valid SSH destination: {host!r}")
    # Prompts (passphrases, unknown host keys) go to the terminal as usual; stdin carries the payload.
    argv = [ssh, "-T", "-o", "ForwardAgent=no", "--", host, remote_command(args)]
    try:
        proc = subprocess.run(argv, input=build_zipapp(payload), capture_output=True, timeout=timeout, check=False)
    except FileNotFoundError:
        raise TransportError(f"{ssh} not found") from None
    except subprocess.TimeoutExpired:
        raise TransportError(f"{host}: no result after {timeout:g}s") from None
    stderr = proc.stderr.decode(errors="replace").strip()
    if proc.returncode == 255:
        raise TransportError(f"{host}: ssh failed: {stderr or 'connection error'}")
    if proc.returncode != 0:
        hint = ""
        if any(s in stderr for s in ("SyntaxError", "ImportError", "python3: not found", "command not found")):
            hint = " (Sameish needs python3 >= 3.12 on the remote machine)"
        raise TransportError(f"{host}: remote Sameish failed (exit {proc.returncode}){hint}: {stderr[-500:]}")
    if len(proc.stdout) > MAX_OUTPUT:
        raise TransportError(f"{host}: output larger than {MAX_OUTPUT} bytes")
    return proc.stdout


def remote_inspect(host: str, ssh: str = "ssh", timeout: float = 600.0) -> dict[str, Any]:
    out = run_remote(host, ["inspect", "--json"], ssh, timeout)
    try:
        return json.loads(out)
    except ValueError as exc:
        raise TransportError(f"{host}: output is not an inventory: {exc}") from None
