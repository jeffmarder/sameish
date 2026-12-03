"""Carry out a plan: one machine at a time, re-checking before every write, stopping at the
first failure. Package managers run interactively so their own confirmation and sudo
prompts appear in the terminal."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from collections.abc import Callable

from .content import parse_keys, redact
from .machine import SAFE_ATOM, SAFE_NAME, Machine
from .plan import KIND_ORDER, Op, Plan


class ApplyError(RuntimeError):
    pass


@dataclass
class Outcome:
    op: Op
    ok: bool
    message: str = ""
    backups: list[str] = field(default_factory=list)


def _fp(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:16]


def set_keys(text: str, values: dict[str, str | None]) -> str:
    """Set or remove "[Section] key" / "key" entries in INI or key=value text, keeping everything else."""
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    pending = dict(values)

    def split_key(k: str) -> tuple[str, str]:
        if k.startswith("[") and "] " in k:
            sec, _, key = k.rpartition("] ")
            return sec + "]", key
        return "", k

    by_section: dict[str, dict[str, str | None]] = {}
    for k, v in pending.items():
        sec, key = split_key(k)
        by_section.setdefault(sec, {})[key] = v

    out: list[str] = []
    section = ""
    seen: set[tuple[str, str]] = set()

    def flush(sec: str) -> None:
        for key, v in by_section.get(sec, {}).items():
            if (sec, key) not in seen and v is not None:
                out.append(f"{key}={v}\n")
                seen.add((sec, key))

    for line in lines:
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            flush(section)
            section = s
            out.append(line)
            continue
        if "=" in s and not s.startswith(("#", ";")):
            key = s.partition("=")[0].strip()
            if key in by_section.get(section, {}):
                seen.add((section, key))
                v = by_section[section][key]
                if v is None:
                    continue  # remove the key: the chosen machine doesn't set it
                prefix = line[: line.index("=") + 1]
                out.append(f"{prefix}{v}\n")
                continue
        out.append(line)
    flush(section)
    present = {s.strip() for s in lines if s.strip().startswith("[")}
    for sec, keys in by_section.items():
        if sec and sec not in present and any(v is not None for v in keys.values()):
            if out and out[-1].strip():
                out.append("\n")
            out.append(f"{sec}\n")
            for key, v in keys.items():
                if v is not None and (sec, key) not in seen:
                    out.append(f"{key}={v}\n")
    return "".join(out)


def _command(op: Op, machine: Machine) -> list[str]:
    from .plan import PACKAGE_COMMAND_FAMILIES

    family = op.params.get("family")
    valid = SAFE_ATOM if family == "gentoo" else SAFE_NAME  # Gentoo names are category/name
    names = [n for n in op.params.get("names", []) if isinstance(n, str) and valid.match(n)]
    if op.kind in ("package-install", "package-remove", "package-mark"):
        if not names or len(names) != len(op.params.get("names", [])):
            raise ApplyError("no valid package names" if not names else "an invalid package name")
        if family not in PACKAGE_COMMAND_FAMILIES[op.kind]:
            raise ApplyError(f"no {op.kind} command for this distribution ({family or 'unknown'})")
    if op.kind == "keywords-accept":
        from .portagerepo import keywords_command
        try:
            return keywords_command(op.params.get("expect", ""), op.params.get("arch", ""), op.params.get("names", []))
        except ValueError as exc:
            raise ApplyError(str(exc)) from None
    if op.kind == "package-install":
        if family == "gentoo":
            # --noreplace: leave installed packages alone; without --oneshot emerge adds them to
            # the world set, so they count as chosen. --ask shows what will be built first.
            return ["emerge", "--ask", "--noreplace", "--", *names]
        return ["pacman", "-S", "--needed", "--", *names] if family == "arch" else ["dnf", "install", "--", *names]
    if op.kind == "package-remove" and family == "gentoo":
        # With package arguments depclean removes only those, only if nothing installed needs
        # them, and drops them from the world file (Portage's _emerge/actions.py and unmerge.py).
        return ["emerge", "--ask", "--depclean", "--", *names]
    if op.kind == "package-mark" and family == "gentoo":
        if op.params.get("reason") == "explicit":
            return ["emerge", "--ask", "--noreplace", "--", *names]  # Portage's own advice for "add to world"
        return ["emerge", "--ask", "--deselect", "--", *names]
    if op.kind == "package-remove":
        return ["pacman", "-Rs", "--", *names] if family == "arch" else ["dnf", "remove", "--", *names]
    if op.kind == "package-mark":
        explicit = op.params.get("reason") == "explicit"
        if family == "arch":
            return ["pacman", "-D", "--asexplicit" if explicit else "--asdeps", "--", *names]
        return ["dnf", "mark", "user" if explicit else "dependency", "--", *names]
    if op.kind in ("service-enable", "service-disable"):
        unit = op.params["unit"]
        if not SAFE_NAME.match(unit):
            raise ApplyError("invalid unit name")
        return ["systemctl"] + (["--user"] if op.params.get("scope") == "user" else []) + \
               ["enable" if op.kind == "service-enable" else "disable", "--", unit]
    if op.kind in ("flatpak-install", "flatpak-remove"):
        from .providers import flatpak as fp
        app, branch, inst = op.params.get("app"), op.params.get("branch"), op.params.get("installation")
        if not (fp.valid_app(app) and fp.valid_branch(branch) and inst in fp.INSTALLATIONS):
            raise ApplyError("invalid Flatpak app, branch or installation")
        if op.kind == "flatpak-remove":
            return ["flatpak", "uninstall", f"--{inst}", "--", f"{app}//{branch}"]
        if not fp.valid_remote(op.params.get("remote")):
            raise ApplyError("invalid Flatpak remote")
        # flatpak asks before installing, and pulls in the runtime the app needs.
        return ["flatpak", "install", f"--{inst}", "--", op.params["remote"], f"{app}//{branch}"]
    if op.kind in ("stow-link", "stow-unlink"):
        d = op.params["dir"]
        if not d.startswith("~/") or ".." in d.split("/") or not SAFE_NAME.match(op.params["package"]):
            raise ApplyError("invalid Stow directory or package")
        base, target = machine.home_path(d[2:]), machine.home_path("")
        # GNU Stow has no "--" separator; -S/-D name the (validated) package explicitly.
        return ["stow", "--dir", base, "--target", target,
                "-D" if op.kind == "stow-unlink" else "-S", op.params["package"]]
    raise ApplyError(f"no command for {op.kind}")


# Operations Sameish carries out itself. Every other kind runs a command (a package manager,
# sudo, flatpak, systemctl, stow) that may ask questions, so it wants a terminal of its own.
IN_PROCESS_KINDS = frozenset({"file-write", "file-delete", "keys-patch", "stow-exit", "dconf-write", "dconf-reset"})


def needs_terminal(op: Op) -> bool:
    return op.kind not in IN_PROCESS_KINDS


def command_preview(op: Op) -> str:
    """Human-readable command, without machine-specific paths."""
    class _Fake:
        def home_path(self, rel: str) -> str:
            return "~/" + rel if rel else "~"
    if op.kind == "keywords-accept":  # a fixed script: show what it does, not its source
        arch = op.params.get("arch")
        entries = ", ".join(f"{n} ~{arch}" for n in op.params.get("names", []) if isinstance(n, str))
        return f"sudo (Sameish) add {entries} to /etc/portage/package.accept_keywords/sameish"
    try:
        cmd = _command(op, _Fake())  # type: ignore[arg-type]
    except ApplyError:
        return ""
    return ("sudo " if op.privileged else "") + " ".join(cmd)


def apply_plan(plan: Plan, machines: dict[str, Machine], allow_removals: bool = False,
               echo: Callable[[str], None] = print) -> list[Outcome]:
    outcomes: list[Outcome] = []
    for side in ("left", "right"):
        ops = [o for o in plan.ops if o.target == side and o.status == "ready"
               and (allow_removals or not o.destructive)]
        if not ops:
            continue
        host = plan.left["hostname"] if side == "left" else plan.right["hostname"]
        echo(f"\n== {host}")
        machine = machines[side]
        ops.sort(key=lambda o: KIND_ORDER.index(o.kind))
        # Testing-branch entries first, in one write, so emerge sees them.
        accepts = [o for o in ops if o.kind == "keywords-accept"]
        if accepts:
            merged = Op("(several)", side, "keywords-accept", "accept testing-branch packages", privileged=True,
                        params={"expect": accepts[0].params.get("expect"), "arch": accepts[0].params.get("arch"),
                                "names": sorted({n for o in accepts for n in o.params.get("names", [])})})
            if len({(o.params.get("expect"), o.params.get("arch")) for o in accepts}) != 1:
                outcomes.extend(Outcome(o, False, "inconsistent plan") for o in accepts)
                return outcomes
            backup = _backup_keywords(accepts[0].params.get("previous"), host)
            if backup:
                echo(f"  (previous package.accept_keywords/sameish saved to {backup})")
            if not _run_command(merged, machine, echo, outcomes, accepts):
                echo("Stopped at the first failure. Nothing after it was attempted.")
                return outcomes
        # Package installs are batched into one command so the package manager resolves them together.
        installs = [o for o in ops if o.kind == "package-install"]
        if installs:
            merged = Op("(several)", side, "package-install", "install packages", privileged=True,
                        params={"family": installs[0].params.get("family"),
                                "names": sorted({n for o in installs for n in o.params.get("names", [])})})
            if not _run_command(merged, machine, echo, outcomes, installs):
                return outcomes
        for op in ops:
            if op.kind in ("package-install", "keywords-accept"):
                continue
            if op.kind in ("file-write", "file-delete"):
                ok = _apply_file(op, plan, machines, side, echo, outcomes)
            elif op.kind == "keys-patch":
                ok = _apply_keys(op, plan, machines, side, echo, outcomes)
            elif op.kind == "stow-exit":
                ok = _apply_unstow(op, machine, echo, outcomes)
            elif op.kind in ("dconf-write", "dconf-reset"):
                ok = _apply_dconf(op, plan, machines, side, echo, outcomes)
            else:
                ok = _run_command(op, machine, echo, outcomes, [op])
            if not ok:
                echo("Stopped at the first failure. Nothing after it was attempted.")
                return outcomes
    return outcomes


def _backup_keywords(previous: Any, host: str) -> str | None:
    """Keep this side's copy of Sameish's package.accept_keywords file before it is replaced
    (it was read at plan time; the write refuses if it changed since)."""
    import os
    from pathlib import Path

    from .machine import _state_backups

    if not isinstance(previous, str) or not previous:
        return None
    safe_host = "".join(c if c.isalnum() or c in "-_." else "_" for c in str(host))[:64] or "machine"
    dest = _state_backups(Path.home()) / safe_host / "etc/portage/package.accept_keywords/sameish"
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(previous)
    return str(dest)


def _run_command(op: Op, machine: Machine, echo, outcomes, members: list[Op]) -> bool:
    try:
        cmd = _command(op, machine)
    except ApplyError as exc:
        outcomes.extend(Outcome(m, False, str(exc)) for m in members)
        return False
    shown = command_preview(op) if op.kind == "keywords-accept" else f"{'sudo ' if op.privileged else ''}{' '.join(cmd)}"
    echo(f"$ {shown}")
    rc = machine.run_interactive(cmd, op.privileged)
    ok, why = rc == 0, "" if rc == 0 else f"exit status {rc}"
    if ok and op.params.get("family") == "gentoo" and op.kind in ("package-remove", "package-mark"):
        why = _gentoo_check(op, machine)  # emerge exits 0 when it decides to keep a package
        ok = not why
    outcomes.extend(Outcome(m, ok, why) for m in members)
    echo("  done" if ok else f"  failed ({why})")
    return ok


def _gentoo_check(op: Op, machine: Machine) -> str:
    """What emerge actually did: '' if the package ended up as asked, else why not."""
    names = op.params.get("names", [])
    try:
        (state,) = machine.probe([{"kind": "portage-state", "names": names}])
    except Exception as exc:
        return f"couldn't confirm the result: {exc}"
    problems = []
    for n in names:
        st = state.get(n) if isinstance(state, dict) else None
        if not isinstance(st, dict):
            problems.append(f"{n}: couldn't confirm the result")
        elif op.kind == "package-remove" and st.get("installed") is not False:
            problems.append(f"{n} is still installed (emerge keeps a package that something else needs, "
                            "or you answered no)")
        elif op.kind == "package-mark":
            want = op.params.get("reason") == "explicit"
            if st.get("in_world") is not want:
                problems.append(f"{n} is {'still not' if want else 'still'} in the world file")
    return "; ".join(problems)


def _apply_unstow(op: Op, machine: Machine, echo, outcomes) -> bool:
    links = op.params.get("links") or []
    res = machine.unstow(op.params.get("dir") or "", op.params.get("package") or "", links)
    res = res if isinstance(res, dict) else {"ok": False, "error": "unexpected answer"}
    if res.get("ok") is True:
        outcomes.append(Outcome(op, True))
        echo(f"✓ {op.summary}  (the sources stay in {op.params.get('dir')})")
        return True
    from .plan import peer_text
    done = res.get("replaced") or []
    msg = peer_text(res.get("error", "failed")) + (f" ({len(done)} link(s) already replaced)" if done else "")
    outcomes.append(Outcome(op, False, msg))
    echo(f"✗ {op.summary}: {msg}")
    return False


def _dconf_values(machine: Machine, path: str) -> dict[str, str] | None:
    from .providers import dconf
    try:
        (a,) = machine.probe([{"kind": "dconf-read", "path": path}])
    except Exception:
        return None
    vals = a.get("values") if isinstance(a, dict) and a.get("ok") is True else None
    if not isinstance(vals, dict) or not all(dconf.valid_key(k) and dconf.valid_value(v) for k, v in vals.items()):
        return None
    return vals


def _apply_dconf(op: Op, plan: Plan, machines, dest, echo, outcomes) -> bool:
    """Re-read both machines, check nothing changed since you decided, then `dconf write`/`reset`
    one key at a time on the destination."""
    from .providers import dconf

    path, src = op.params["path"], op.params["source"]

    def fail(msg: str) -> bool:
        outcomes.append(Outcome(op, False, msg))
        echo(f"✗ {op.summary}: {msg}")
        return False

    if not dconf.valid_dir(path) or src not in ("left", "right"):
        return fail("invalid dconf operation")
    vals = {s: _dconf_values(machines[s], path) for s in ("left", "right")}
    if vals["left"] is None or vals["right"] is None:
        return fail("couldn't read the values on both machines")
    changes: dict[str, str | None] = {}
    if "keys" in op.params:  # key-level choices
        shown = {s: dconf.shown(vals[s]) for s in vals}
        mk = {"left": plan.left["machine_key"], "right": plan.right["machine_key"]}
        for key, fingerprint in op.params["keys"].items():
            if not dconf.valid_key(key):
                return fail("invalid dconf key")
            if _fp({mk["left"]: shown["left"].get(key), mk["right"]: shown["right"].get(key)}) != fingerprint:
                return fail(f"{key} changed since you decided; review it again")
            if shown[src].get(key) != vals[src].get(key):
                return fail(f"{key} holds a secret; it isn't copied key by key")
            changes[key] = vals[src].get(key)
    else:
        expect = op.params.get("expect") or {}
        for s in ("left", "right"):
            if (dconf.dir_fp(vals[s]) if vals[s] else None) != expect.get(s):
                return fail("changed since the plan was made; compare again")
        s_vals, d_vals = vals[src], vals[dest]
        if op.kind == "dconf-write":
            changes = {k: v for k, v in s_vals.items() if d_vals.get(k) != v}
        else:
            changes = {k: None for k in d_vals if k not in s_vals}
    res = machines[dest].dconf_apply(path, changes)
    if not isinstance(res, dict) or res.get("ok") is not True:
        from .plan import peer_text
        done = res.get("done") if isinstance(res, dict) else None
        return fail(peer_text((res or {}).get("error") if isinstance(res, dict) else "unexpected answer")
                    + (f" ({len(done)} value(s) already changed)" if done else ""))
    outcomes.append(Outcome(op, True))
    echo(f"✓ {op.summary}")
    return True


MAX_SYNCS = 50  # syncs remembered per pair of machines, for the diary


def after_apply(outcomes: list[Outcome], store, plan: Plan | None = None) -> None:
    """Bookkeeping once changes are made: a finished Stow exit is no longer a decision, and "linked"
    is no longer the agreed state for that package. The sync itself is remembered for the diary."""
    for o in outcomes:
        if o.ok and o.op.kind == "stow-exit":
            store.forget_after_unstow(o.op.item)
    if outcomes and plan is not None:
        keys = {"left": plan.left["machine_key"], "right": plan.right["machine_key"]}
        syncs = store.data.setdefault("syncs", [])
        syncs.append({"at": datetime.now(UTC).isoformat(timespec="seconds"),
                      "ops": [{"machine": keys[o.op.target], "summary": o.op.summary, "item": o.op.item, "ok": o.ok}
                              for o in outcomes]})
        del syncs[:-MAX_SYNCS]
    store.save()


def _apply_file(op: Op, plan: Plan, machines, side, echo, outcomes) -> bool:
    ident, rel = op.params["id"], op.params["rel"]
    path = f"{ident}/{rel}" if rel else ident
    write = {"id": ident, "rel": rel, "action": "delete" if op.kind == "file-delete" else "write",
             "expect": op.params.get("expect")}
    if op.kind == "file-write":
        src = op.params["source"]
        sid, srel = op.params.get("source_id", ident), op.params.get("source_rel", rel)
        raw = machines[src].read_raw([sid]).get(sid, {})
        f = raw.get("files", {}).get(srel)
        if raw.get("kind") == "error" or not f or "b64" not in f:
            outcomes.append(Outcome(op, False, raw.get("error") or f"{path}: could not read it on the source"))
            echo(f"✗ {op.summary}: could not read the source")
            return False
        if f["fp"] != op.params.get("source_fp"):
            outcomes.append(Outcome(op, False, f"{path} changed on the source since the plan was made"))
            echo(f"✗ {op.summary}: changed on the source since the plan; compare again")
            return False
        write.update(data=f["b64"], mode=f.get("mode"))
    res = machines[side].write_files([write])[0]
    if res.get("ok"):
        outcomes.append(Outcome(op, True, backups=[res["backup"]] if res.get("backup") else []))
        echo(f"✓ {op.summary}" + (f"  (backup: {res['backup']})" if res.get("backup") else ""))
        return True
    outcomes.append(Outcome(op, False, res.get("error", "failed")))
    echo(f"✗ {op.summary}: {res.get('error')}")
    return False


def _apply_keys(op: Op, plan: Plan, machines, dest, echo, outcomes) -> bool:
    ident, rel, src = op.params["id"], op.params["rel"], op.params["source"]
    name = rel or ident.rsplit("/", 1)[-1]
    raws = {s: machines[s].read_raw([ident]).get(ident, {}).get("files", {}).get(rel) for s in ("left", "right")}
    if not raws[src] or "b64" not in raws[src] or (raws[dest] is not None and "b64" not in raws[dest]):
        outcomes.append(Outcome(op, False, "could not read the file on both machines"))
        echo(f"✗ {op.summary}: could not read the file")
        return False
    text = {s: base64.b64decode(raws[s]["b64"]).decode("utf-8", "replace") if raws[s] else "" for s in raws}
    shown = {s: parse_keys(name, redact(text[s])) or {} for s in text}
    real = {s: parse_keys(name, text[s]) or {} for s in text}
    mk = {"left": plan.left["machine_key"], "right": plan.right["machine_key"]}
    values: dict[str, str | None] = {}
    for key, fingerprint in op.params["keys"].items():
        if _fp({mk["left"]: shown["left"].get(key), mk["right"]: shown["right"].get(key)}) != fingerprint:
            outcomes.append(Outcome(op, False, f"{key} changed since you decided (or holds a secret)"))
            echo(f"✗ {op.summary}: {key} changed since you decided; review it again")
            return False
        if shown[src].get(key) != real[src].get(key):
            # The value was redacted when you chose it; you never saw what would be copied.
            outcomes.append(Outcome(op, False, f"{key} holds a secret; it isn't copied key by key"))
            echo(f"✗ {op.summary}: {key} holds a secret; copy the whole file if you really mean to")
            return False
        values[key] = real[src].get(key)
    patched = set_keys(text[dest], values)
    # A Stow-managed file is written at its source, never through the link.
    real = (raws[dest] or {}).get("path")
    wid, wrel = (real, "") if real and real != (f"{ident}/{rel}" if rel else ident) else (ident, rel)
    res = machines[dest].write_files([{
        "id": wid, "rel": wrel, "action": "write", "expect": raws[dest]["fp"] if raws[dest] else None,
        "data": base64.b64encode(patched.encode()).decode(), "mode": (raws[dest] or raws[src]).get("mode"),
    }])[0]
    if res.get("ok"):
        outcomes.append(Outcome(op, True, backups=[res["backup"]] if res.get("backup") else []))
        echo(f"✓ {op.summary}" + (f"  (backup: {res['backup']})" if res.get("backup") else ""))
        return True
    outcomes.append(Outcome(op, False, res.get("error", "failed")))
    echo(f"✗ {op.summary}: {res.get('error')}")
    return False
