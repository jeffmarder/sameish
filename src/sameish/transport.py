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
MAX_ERROR_OUTPUT = 256 * 1024
# No agent, X11 or port forwarding and no local commands, whatever the user's ssh config says.
SSH_HARDENING = ["-x", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no"]



def remote_command(args: list[str]) -> str:
    """Fixed remote shell command: unpack the payload to a temp dir, run it, clean up."""
    run = " ".join(shlex.quote(a) for a in args)
    script = (
        'd=$(mktemp -d) || exit 97; '
        f'cat > "$d/sameish.pyz" && python3 "$d/sameish.pyz" {run}; '
        'rc=$?; rm -rf "$d"; exit $rc'
    )
    return "sh -c " + shlex.quote(script)


_HOST = re.compile(r"^[A-Za-z0-9_.@:\[\]%-]+\Z")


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


def _run_capped(argv: list[str], data: bytes, timeout: float) -> tuple[int, bytes | None, bytes]:
    """Run argv feeding data on stdin; read at most MAX_OUTPUT bytes of stdout (None if the peer
    sends more) and MAX_ERROR_OUTPUT of stderr, without buffering unbounded output first."""
    import threading

    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = bytearray()
    err = bytearray()
    too_big = threading.Event()

    def feed() -> None:
        try:
            proc.stdin.write(data)
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass

    def drain(stream, buf: bytearray, cap: int, flag: threading.Event | None) -> None:
        while chunk := stream.read(65536):
            if len(buf) + len(chunk) > cap:
                buf.extend(chunk[: cap - len(buf)])
                if flag is not None:
                    flag.set()
                    proc.kill()
                    return
                continue
            buf.extend(chunk)

    threads = [threading.Thread(target=feed, daemon=True),
               threading.Thread(target=drain, args=(proc.stdout, out, MAX_OUTPUT, too_big), daemon=True),
               threading.Thread(target=drain, args=(proc.stderr, err, MAX_ERROR_OUTPUT, None), daemon=True)]
    for t in threads:
        t.start()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise
    for t in threads:
        t.join(timeout=5)
    return proc.returncode, (None if too_big.is_set() else bytes(out)), bytes(err)


def valid_host(host: str) -> bool:
    return bool(_HOST.match(host)) and not host.startswith("-")


def run_remote(host: str, args: list[str], ssh: str = "ssh", timeout: float = 600.0,
               payload: bytes | None = None) -> bytes:
    if not valid_host(host):
        raise TransportError(f"not a valid SSH destination: {host!r}")
    # Prompts (passphrases, unknown host keys) go to the terminal as usual; stdin carries the payload.
    argv = [ssh, "-T", *SSH_HARDENING, "--", host, remote_command(args)]
    try:
        returncode, stdout, stderr_bytes = _run_capped(argv, build_zipapp(payload), timeout)
    except FileNotFoundError:
        raise TransportError(f"{ssh} not found") from None
    except subprocess.TimeoutExpired:
        raise TransportError(f"{host}: no result after {timeout:g}s") from None
    if stdout is None:
        raise TransportError(f"{host}: output larger than {MAX_OUTPUT} bytes")
    stderr = stderr_bytes.decode(errors="replace").strip()
    if returncode == 255:
        raise TransportError(f"{host}: ssh failed: {stderr or 'connection error'}")
    if returncode != 0:
        hint = ""
        if any(s in stderr for s in ("SyntaxError", "ImportError", "python3: not found", "command not found")):
            hint = " (Sameish needs python3 >= 3.12 on the remote machine)"
        raise TransportError(f"{host}: remote Sameish failed (exit {returncode}){hint}: {stderr[-500:]}")
    return stdout


def remote_inspect(host: str, ssh: str = "ssh", timeout: float = 600.0) -> dict[str, Any]:
    out = run_remote(host, ["inspect", "--json"], ssh, timeout)
    try:
        return json.loads(out)
    except RecursionError:
        raise TransportError(f"{host}: output nested too deeply") from None
    except ValueError as exc:
        raise TransportError(f"{host}: output is not an inventory: {exc}") from None
