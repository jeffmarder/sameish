"""Local web UI server, in the spirit of fish_config.

Binds to 127.0.0.1 only. The browser is opened through a private (0600) launch page
that posts a one-time code (or, with --no-browser, a one-time link), which is
exchanged for an HttpOnly, SameSite=Strict session cookie: the session secret never
appears in a URL, process argument or history. The Host header is checked against
DNS rebinding; API POSTs need a custom header and JSON; the page runs under a
nonce-based Content-Security-Policy. Everything is stdlib.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sys
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from ..availability import enrich
from ..compare import compare
from ..equivalence import Equivalences, family_of
from ..overview import diary, meter
from ..plan import file_choice_done, home_file_fingerprint
from ..content import REDACTED, compare_setting
from ..session import (
    DecisionStore, Item, annotate_drift, apply_decisions, build_items, file_key, record_agreement,
    save_last_session, stow_summary,
)
from ..transport import TransportError

ASSETS = Path(__file__).parent


def _fp(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:16]


class App:
    """Session state shared by request handlers."""

    def __init__(self, left_spec: str, right_spec: str, loader, machines=None, refresh_metadata: bool = False,
                 terminal: bool = False) -> None:
        self.specs = (left_spec, right_spec)
        # True for real machines: plans that run commands are applied with `sameish apply` in a
        # terminal of their own, not in the one running the server. The demo applies in place.
        self.terminal = terminal
        self.loader = loader
        self.machines = machines or {"left": None, "right": None}
        self.refresh_metadata = refresh_metadata
        self.lock = threading.Lock()
        self.job: dict[str, Any] | None = None
        self.content_cache: dict[tuple[str, str], dict[str, Any]] = {}
        self.refresh()

    # --- session --------------------------------------------------------------------
    def refresh(self) -> None:
        """Inspect both machines again, then recompute."""
        self.recompute(*(self.loader(s) for s in self.specs))

    def recompute(self, inv_l=None, inv_r=None) -> None:
        """Rebuild the session from inventories (the cached ones by default), e.g. after a
        confirmed equivalence."""
        if inv_l is None:
            inv_l, inv_r = self.inv["left"], self.inv["right"]
        self.equivalences = Equivalences.load()
        cmp = compare(inv_l, inv_r, self.equivalences)
        items = build_items(cmp)
        store = DecisionStore.for_peers(cmp.left, cmp.right)
        apply_decisions(items, store)
        cmp.notes.extend(enrich(items, {"left": inv_l, "right": inv_r}, self.machines, self.refresh_metadata,
                                self.equivalences))
        annotate_drift(items, store)
        record_agreement(cmp, store)
        store.save()
        save_last_session(cmp, items)
        with self.lock:
            self.inv = {"left": inv_l, "right": inv_r}
            self.cmp, self.items, self.store = cmp, items, store
            self.by_key = {i.key: i for i in items}
            self.content_cache.clear()

    def session(self) -> dict[str, Any]:
        with self.lock:
            subs, pending = self._sub_decision_counts(), self._sub_pending_counts()
            return {
                "left": self.cmp.left, "right": self.cmp.right,
                "items": [dict(i.to_dict(), sub_decisions=subs.get(i.key, 0), sub_pending=pending.get(i.key, 0))
                          for i in self.items],
                "same": {"home": self.cmp.home_same, "packages": self.cmp.packages_both,
                         "flatpak": self.cmp.flatpak_both, "dconf": self.cmp.dconf_same},
                "stow": stow_summary(self.cmp),
                "unstow": [{"key": k, "side": "left" if d.get("machine") == self.cmp.left["machine_key"] else "right",
                            "package": d.get("package")} for k, d in self.store.unstow_decisions()],
                "notes": self.cmp.notes,
                "meter": meter(self.cmp, self.items),
                "readonly": {side: m is None or not getattr(m, "writable", True) for side, m in self.machines.items()},
            }

    def overview(self) -> dict[str, Any]:
        with self.lock:
            return {"meter": meter(self.cmp, self.items),
                    "diary": diary(self.inv, self.cmp, self.items, self.store.data)}

    def _sub_decision_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for key in self.store.decisions:
            if "#" in key:
                base = key.split("#", 1)[0]
                counts[base] = counts.get(base, 0) + 1
        return counts

    def _sub_pending_counts(self) -> dict[str, int]:
        """Choices inside an item (a file, a key) that would still change something: not ones
        already carried out (the file is the same now), not "keep different", and not ones a
        whole-item decision overrides. What the "Plan & apply (N)" count is made of."""
        counts: dict[str, int] = {}
        for key, d in self.store.decisions.items():
            if "#" not in key or d.get("action") != "use":
                continue
            base, rest = key.split("#", 1)
            item = self.by_key.get(base)
            if item is None or (item.decision and item.decision.get("action") in ("use", "ignore")):
                continue  # the item is the same now, or decided as a whole
            rel = d.get("file") if "file" in d else rest.partition("::")[0]
            if isinstance(rel, str) and rel and item.area == "home" and file_choice_done(self.inv, item.title, rel):
                continue  # that file is the same on both machines now (applied earlier)
            counts[base] = counts.get(base, 0) + 1
        return counts

    # --- drill-down -----------------------------------------------------------------
    def _content(self, side: str, ident: str) -> dict[str, Any]:
        cache_key = (side, ident)
        if cache_key not in self.content_cache:
            machine = self.machines.get(side)
            self.content_cache[cache_key] = machine.read_setting(ident) if machine is not None else \
                {"id": ident, "error": "content is not available from a saved inventory"}
        return self.content_cache[cache_key]

    def _dconf_content(self, side: str, path: str) -> dict[str, Any]:
        """A dconf directory's values, shaped like a key=value settings file and redacted the same way."""
        from ..content import redact
        from ..providers import dconf

        cache_key = (side, "dconf:" + path)
        if cache_key not in self.content_cache:
            machine = self.machines.get(side)
            if machine is None:
                out = {"id": path, "error": "values are not available from a saved inventory"}
            else:
                try:
                    (a,) = machine.probe([{"kind": "dconf-read", "path": path}])
                except Exception as exc:
                    a = {"ok": False, "error": str(exc)}
                vals = a.get("values") if isinstance(a, dict) and a.get("ok") is True else None
                if isinstance(vals, dict) and all(dconf.valid_key(k) and dconf.valid_value(v) for k, v in vals.items()):
                    out = {"id": path, "exists": True, "partial": False,
                           "files": {"": {"kind": "text", "text": redact(dconf.as_text(vals))}}}
                else:
                    out = {"id": path, "error": (a.get("error") if isinstance(a, dict) else None) or "unexpected answer"}
            self.content_cache[cache_key] = out
        return self.content_cache[cache_key]

    def detail(self, key: str) -> dict[str, Any]:
        item = self.by_key.get(key)
        if item is None:
            raise KeyError(key)
        out: dict[str, Any] = {"item": item.to_dict()}
        if item.area in ("home", "dconf"):
            read = self._content if item.area == "home" else self._dconf_content
            left = read("left", item.title) if item.left else None
            right = read("right", item.title) if item.right else None
            errors = [c["error"] for c in (left, right) if c and c.get("error")]
            out["errors"] = errors
            files = compare_setting(None if left and left.get("error") else left,
                                    None if right and right.get("error") else right)
            mk = (self.cmp.left["machine_key"], self.cmp.right["machine_key"])
            for f in files:
                for e in f.get("entries", []):
                    e["sub_key"] = f"{item.key}#{f['name']}::{e['key']}"
                    e["secret"] = any(REDACTED in str(e.get(side) or "") for side in ("left", "right"))
                    e["fingerprint"] = _fp({mk[0]: e["left"], mk[1]: e["right"]})
                    d = self.store.decisions.get(e["sub_key"])
                    e["decision"] = d if d and d.get("fingerprint") == e["fingerprint"] else None
                    e["decision_stale"] = bool(d) and e["decision"] is None
            if item.area == "home":
                for f in files:
                    if not f.get("name") or self._file_choice_fp(item, f["name"]) is None:
                        continue
                    f["file_key"] = file_key(item.key, f["name"])
                    d = self.store.decisions.get(f["file_key"])
                    f["file_decision"] = d if d and d.get("fingerprint") == self._file_choice_fp(item, f["name"]) else None
                    f["file_decision_stale"] = bool(d) and f["file_decision"] is None
            out["files"] = files
            out["partial"] = any(c.get("partial") for c in (left, right) if c)
        elif item.area == "package":
            out["packages"] = self._package_detail(item)
        return out

    def _file_choice_fp(self, item: Item, rel: str) -> str | None:
        """Fingerprint of a choosable file inside a home folder; None if it can't be chosen alone."""
        if item.area != "home" or not rel or rel.startswith("/") or ".." in rel.split("/"):
            return None
        mk = {"left": self.cmp.left["machine_key"], "right": self.cmp.right["machine_key"]}
        return home_file_fingerprint(self.inv, mk, item.title, rel)

    def _package_detail(self, item: Item) -> dict[str, Any]:
        def describe(side: str, names: list[str]) -> list[dict[str, Any]]:
            inv = self.inv[side]
            res = {r["id"]: r for r in inv["resources"] if r["kind"] == "package"}
            index = inv.get("package_index", {})
            out = []
            for n in names:
                r = res.get(n, {})
                ix = index.get(n, {})
                out.append({"name": n, "version": r.get("attrs", {}).get("version"),
                            "description": r.get("attrs", {}).get("description"),
                            "url": r.get("attrs", {}).get("url") or ix.get("url"),
                            "repository": r.get("attrs", {}).get("repository"),
                            "classification": r.get("classification", "dependency"),
                            "evidence": r.get("evidence", []), "bins": ix.get("bins", [])[:12],
                            "apps": ix.get("apps", [])[:6]})
            return out

        def names(v: dict[str, Any] | None) -> list[str]:
            if not v:
                return []
            return [v["chosen"]] if "chosen" in v else list(v.get("installed", []))[:5]

        return {"left": describe("left", names(item.left)), "right": describe("right", names(item.right))}

    # --- plan and apply -------------------------------------------------------------
    def plan(self, allow_removals: bool = False) -> dict[str, Any]:
        from ..apply import command_preview
        from ..plan import Op, build_plan

        if any(m is None for m in self.machines.values()):
            return {"error": "apply needs both machines live ('local' or an SSH host), not saved inventories",
                    "ops": [], "notes": []}
        with self.lock:  # snapshot; probing the machines happens outside the lock
            import copy
            cmp, items, inv, eqv = self.cmp, copy.deepcopy(self.items), self.inv, self.equivalences
            decisions = copy.deepcopy(self.store.decisions)
        plan = build_plan(cmp, items, decisions, inv, self.machines,
                          refresh_metadata=self.refresh_metadata, equivalences=eqv)
        self.last_plan = plan
        out = plan.to_dict()
        for op, d in zip(plan.ops, out["ops"], strict=True):
            d["command"] = command_preview(op) if op.kind not in ("file-write", "file-delete", "keys-patch") else ""
            d["ready"] = op.status == "ready" and (allow_removals or not op.destructive)
        out["installs"] = {}
        for side in ("left", "right"):
            names = sorted({n for o in plan.ops if o.target == side and o.kind == "package-install"
                            and o.status == "ready" for n in o.params.get("names", [])})
            fam = next((o.params.get("family") for o in plan.ops if o.target == side and o.kind == "package-install"), None)
            if names:
                out["installs"][side] = command_preview(Op("", side, "package-install", "", privileged=True,
                                                           params={"family": fam, "names": names}))
        out["ready"] = sum(1 for d in out["ops"] if d["ready"])
        out["terminal"] = self._terminal_info(plan, allow_removals)
        return out

    def _terminal_info(self, plan, allow_removals: bool) -> dict[str, Any] | None:
        """The terminal command, when this plan runs commands that should get their own terminal."""
        from ..apply import needs_terminal
        from ..cli import terminal_command

        if not self.terminal:
            return None
        kinds = sorted({o.kind for o in plan.ops if o.status == "ready" and (allow_removals or not o.destructive)
                        and needs_terminal(o)})
        if not kinds:
            return None
        return {"command": terminal_command(*self.specs, allow_removals, self.refresh_metadata), "kinds": kinds}

    def start_apply(self, allow_removals: bool) -> dict[str, Any]:
        from ..apply import apply_plan

        with self.lock:
            if self.job and self.job["state"] == "running":
                raise ValueError("an apply is already running")
            plan = getattr(self, "last_plan", None)
            if plan is None:
                raise ValueError("review the plan first")
            info = self._terminal_info(plan, allow_removals)
            if info:
                raise ValueError(f"this plan runs commands that ask questions: run it in a terminal: {info['command']}")
            job = {"state": "running", "log": [], "done": 0, "failed": 0, "error": None}
            self.job = job

        def run() -> None:
            try:
                outcomes = apply_plan(plan, self.machines, allow_removals=allow_removals, echo=job["log"].append)
                from ..apply import after_apply
                with self.lock:
                    after_apply(outcomes, self.store, plan)
                job["done"] = sum(1 for o in outcomes if o.ok)
                job["failed"] = sum(1 for o in outcomes if not o.ok)
                job["log"].append("Inspecting both machines again…")
                self.refresh()
                job["log"].append("Done.")
            except Exception as exc:
                job["error"] = str(exc)
            finally:
                self.last_plan = None
                job["state"] = "finished"

        threading.Thread(target=run, daemon=True).start()
        return self.job_status()

    def job_status(self) -> dict[str, Any]:
        job = self.job or {"state": "idle", "log": []}
        return {k: (list(v) if k == "log" else v) for k, v in job.items()}

    # --- equivalences ---------------------------------------------------------------
    def search(self, side: str, text: str) -> dict[str, Any]:
        """Search one machine's repositories, plus packages already installed there."""
        machine = self.machines.get(side)
        installed = []
        q = text.lower().strip()
        if q:
            for name, entry in self.inv[side].get("package_index", {}).items():
                if q in name.lower():
                    installed.append({"name": name, "description": "", "url": entry.get("url", ""), "installed": True})
        installed.sort(key=lambda r: (len(r["name"]), r["name"]))
        if machine is None:
            return {"error": "no live machine to search", "results": installed[:20]}
        try:
            (found,) = machine.probe([{"kind": "query", "text": text}], refresh_metadata=self.refresh_metadata)
        except Exception as exc:
            return {"error": str(exc), "results": installed[:20]}
        names = {r["name"] for r in installed}
        results = installed[:20] + [r for r in found.get("results", []) if r["name"] not in names]
        return {"error": found.get("error"), "results": results[:50]}

    def equivalence(self, payload: dict[str, Any]) -> dict[str, Any]:
        side, name = payload.get("side"), payload.get("name")
        if side not in ("left", "right") or not isinstance(name, str):
            raise ValueError("bad equivalence request")
        other = "right" if side == "left" else "left"
        fam, ofam = family_of(self.inv[side]), family_of(self.inv[other])
        eqv = Equivalences.load()
        names = [n for n in payload.get("names", []) if isinstance(n, str)]
        if names:
            eqv.confirm(fam, [name], ofam, names)
        else:
            eqv.forget(fam, [name], ofam)
        eqv.save()
        self.recompute()
        return self.session()

    # --- decisions ------------------------------------------------------------------
    def decide(self, payload: dict[str, Any]) -> dict[str, Any]:
        action = payload.get("action")
        source_side = payload.get("source")
        source = self.cmp.left["machine_key"] if source_side == "left" else \
            self.cmp.right["machine_key"] if source_side == "right" else None
        done = []
        with self.lock:
            if action == "unstow":
                # Stop managing a Stow package on one machine: only a package linked there.
                pkg = payload.get("package")
                side = source_side if source_side in ("left", "right") else None
                if side is None or not isinstance(pkg, str) or pkg not in self.cmp.stow_linked[side]:
                    raise ValueError("not a Stow package linked on that machine")
                done.append(self.store.decide_unstow(source, pkg))
                self.store.save()
                self.last_plan = None
                return {"done": done}
            for entry in payload.get("items", []):
                key = entry.get("key") if isinstance(entry, dict) else None
                if not isinstance(key, str):
                    continue
                if action == "clear" and (key.startswith("unstow:") or "#" in key):
                    if self.store.clear(key):
                        done.append(key)
                    continue
                if action == "use" and isinstance(entry.get("file"), str):
                    # A per-file choice: the server, not the page, says what the choice is about.
                    base, rel = self.by_key.get(key), entry["file"]
                    fp = self._file_choice_fp(base, rel) if base is not None else None
                    if fp is None:
                        raise ValueError("that file can't be chosen on its own")
                    target = Item(key=file_key(base.key, rel), area="home", title=rel, state="file-differs",
                                  left=None, right=None, fingerprint=fp)
                    self.store.decide(target, action, source, file=rel)
                    done.append(target.key)
                    continue
                if "#" in key:
                    base = self.by_key.get(key.split("#", 1)[0])
                    if base is None or not isinstance(entry.get("fingerprint"), str):
                        continue
                    target = Item(key=key, area=base.area, title=key.split("#", 1)[1], state="key-differs",
                                  left=None, right=None, fingerprint=entry["fingerprint"])
                else:
                    target = self.by_key.get(key)
                    if target is None:
                        continue
                if action == "clear":
                    self.store.clear(key)
                else:
                    self.store.decide(target, action, source)
                done.append(key)
            self.store.save()
            self.last_plan = None  # decisions changed: the reviewed plan no longer applies
            for i in self.items:
                i.decision, i.view = None, "open"
            apply_decisions(self.items, self.store)
        return {"done": done}


COOKIE = "sameish_session"


class Launch:
    """One-time launch codes, exchanged for the session cookie on first use. The session secret
    itself never appears in a URL, a process argument or browser history."""

    def __init__(self) -> None:
        self.codes: set[str] = set()
        self.lock = threading.Lock()

    def new(self) -> str:
        code = secrets.token_urlsafe(24)
        with self.lock:
            self.codes.add(code)
        return code

    def use(self, code: str) -> bool:
        with self.lock:
            for known in list(self.codes):
                if hmac.compare_digest(known.encode(), code.encode("utf-8", "replace")):
                    self.codes.discard(known)
                    return True
        return False


def make_handler(app: App, token: str, port_ref: list[int], launch: Launch | None = None):
    launch = launch or Launch()
    template = None

    def render_page(nonce: str) -> bytes:
        nonlocal template
        if template is None:
            html = (ASSETS / "index.html").read_text()
            html = html.replace("/*CSS*/", (ASSETS / "app.css").read_text())
            template = html.replace("/*JS*/", (ASSETS / "app.js").read_text())
        return template.replace("<script>", f'<script nonce="{nonce}">', 1).encode()

    def same(a: str, b: str) -> bool:
        return hmac.compare_digest(a.encode("utf-8", "replace"), b.encode("utf-8", "replace"))

    class Handler(BaseHTTPRequestHandler):
        server_version = "sameish"

        def log_message(self, fmt, *args):  # quiet by default
            pass

        def _host_ok(self) -> bool:
            host = self.headers.get("Host", "")
            return host in (f"127.0.0.1:{port_ref[0]}", f"localhost:{port_ref[0]}")

        def _authenticated(self) -> bool:
            from http.cookies import CookieError, SimpleCookie
            header = self.headers.get("X-Sameish-Token")
            if header is not None:
                return same(header, token)
            try:
                jar = SimpleCookie(self.headers.get("Cookie", ""))
            except CookieError:
                return False
            return COOKIE in jar and same(jar[COOKIE].value, token)

        def _start_session(self) -> None:
            """Exchange a valid launch code for the session cookie, then load the app.

            Not a redirect: when the launch comes from the local launch page (file://), the
            browser treats a redirect as part of a cross-site navigation and withholds the
            SameSite=Strict cookie it was just given. This small page sets the cookie, then
            navigates from Sameish's own origin, which is same-site, so the cookie is sent."""
            nonce = secrets.token_urlsafe(16)
            body = ("<!doctype html><meta charset=utf-8><title>sameish</title>"
                    "<p style='font:15px system-ui;margin:2em'>Opening sameish… "
                    "<a href='/'>continue</a></p>"
                    # Keep a deep link's fragment (#item=…, #plan); "/" + "#…" can't leave this origin.
                    f"<script nonce='{nonce}'>location.replace('/' + location.hash)</script>").encode()
            self.send_response(HTTPStatus.OK)
            self.send_header("Set-Cookie", f"{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                             "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _send(self, status: int, body: bytes, ctype: str, nonce: str | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            script = f"'nonce-{nonce}'" if nonce else "'none'"
            self.send_header("Content-Security-Policy",
                             f"default-src 'none'; script-src {script}; style-src 'unsafe-inline'; "
                             "connect-src 'self'; img-src data:; form-action 'none'; frame-ancestors 'none'; "
                             "base-uri 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> bytes | None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return None
            if length < 0 or length > 1_000_000:
                return None
            return self.rfile.read(length)

        def _json(self, status: int, obj: Any) -> None:
            self._send(status, json.dumps(obj).encode(), "application/json")

        def do_GET(self) -> None:
            url = urlparse(self.path)
            query = parse_qs(url.query)
            if not self._host_ok():
                return self._send(HTTPStatus.FORBIDDEN, b"forbidden", "text/plain")
            if url.path == "/" and "t" in query:
                if launch.use(query["t"][0]):
                    return self._start_session()
                return self._send(HTTPStatus.FORBIDDEN, b"This link has already been used or is not valid. "
                                  b"Start sameish ui again for a new one.", "text/plain; charset=utf-8")
            if not self._authenticated():
                return self._send(HTTPStatus.FORBIDDEN, b"Open sameish from the link it printed "
                                  b"(each link works once).", "text/plain; charset=utf-8")
            try:
                if url.path == "/":
                    nonce = secrets.token_urlsafe(16)
                    return self._send(HTTPStatus.OK, render_page(nonce), "text/html; charset=utf-8", nonce)
                if url.path == "/api/session":
                    return self._json(HTTPStatus.OK, app.session())
                if url.path == "/api/overview":
                    return self._json(HTTPStatus.OK, app.overview())
                if url.path == "/api/item":
                    return self._json(HTTPStatus.OK, app.detail((query.get("key") or [""])[0]))
                if url.path == "/api/plan":
                    return self._json(HTTPStatus.OK, app.plan((query.get("removals") or ["0"])[0] == "1"))
                if url.path == "/api/apply":
                    return self._json(HTTPStatus.OK, app.job_status())
                if url.path == "/api/search":
                    side = (query.get("side") or [""])[0]
                    if side not in ("left", "right"):
                        return self._json(HTTPStatus.BAD_REQUEST, {"error": "bad side"})
                    return self._json(HTTPStatus.OK, app.search(side, (query.get("q") or [""])[0][:200]))
            except KeyError:
                return self._json(HTTPStatus.NOT_FOUND, {"error": "no such item"})
            self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")

        def do_POST(self) -> None:
            url = urlparse(self.path)
            if not self._host_ok():
                return self._send(HTTPStatus.FORBIDDEN, b"forbidden", "text/plain")
            if url.path == "/launch":
                # From the private launch page: a form post carrying a one-time code.
                body = self._read_body()
                code = (parse_qs((body or b"").decode("utf-8", "replace")).get("t") or [""])[0]
                if launch.use(code):
                    return self._start_session()
                return self._send(HTTPStatus.FORBIDDEN, b"This launch code has already been used.", "text/plain")
            # API calls need the session, a header no cross-site page can send, and JSON.
            if not self._authenticated() or (self.headers.get("X-Sameish") != "1" and \
                    self.headers.get("X-Sameish-Token") is None):
                return self._send(HTTPStatus.FORBIDDEN, b"forbidden", "text/plain")
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self._send(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, b"json only", "text/plain")
            body = self._read_body()
            if body is None:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "bad request size"})
            try:
                payload = json.loads(body or b"{}")
                if not isinstance(payload, dict):
                    raise ValueError("expected an object")
            except (ValueError, RecursionError):
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "bad json"})
            try:
                if url.path == "/api/decide":
                    if payload.get("action") not in ("use", "different", "ignore", "clear", "unstow"):
                        return self._json(HTTPStatus.BAD_REQUEST, {"error": "bad action"})
                    if payload.get("action") in ("use", "unstow") and payload.get("source") not in ("left", "right"):
                        return self._json(HTTPStatus.BAD_REQUEST, {"error": "needs a machine"})
                    try:
                        return self._json(HTTPStatus.OK, app.decide(payload))
                    except ValueError as exc:
                        return self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                if url.path == "/api/apply":
                    if payload.get("confirm") != "apply":
                        return self._json(HTTPStatus.BAD_REQUEST, {"error": "apply needs explicit confirmation"})
                    return self._json(HTTPStatus.OK, app.start_apply(bool(payload.get("allow_removals"))))
                if url.path == "/api/equivalence":
                    return self._json(HTTPStatus.OK, app.equivalence(payload))
                if url.path == "/api/refresh":
                    app.refresh()
                    return self._json(HTTPStatus.OK, app.session())
            except ValueError as exc:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except (TransportError, OSError) as exc:
                return self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")

    return Handler


def _launch_page(port: int, code: str) -> Path:
    """A private (0600) page that posts a one-time launch code, so neither the code nor the
    session secret ends up in the browser's process arguments or history."""
    import os
    import tempfile

    runtime = os.environ.get("XDG_RUNTIME_DIR")
    fd, name = tempfile.mkstemp(prefix="sameish-", suffix=".html",
                                dir=runtime if runtime and os.path.isdir(runtime) else None)
    with os.fdopen(fd, "w") as f:  # mkstemp creates the file 0600
        f.write(
            "<!doctype html><meta charset=utf-8><title>sameish</title>"
            f'<form id=f method=post action="http://127.0.0.1:{port}/launch">'
            f'<input type=hidden name=t value="{code}"><noscript><button>Open sameish</button></noscript></form>'
            "<script>document.getElementById('f').submit()</script>")
    return Path(name)


def _run_server(app: App, open_browser: bool, port: int, banner: str = "") -> int:
    token = secrets.token_urlsafe(32)
    launch = Launch()
    port_ref = [0]
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app, token, port_ref, launch))
    port_ref[0] = httpd.server_address[1]
    page = None
    url = f"http://127.0.0.1:{port_ref[0]}/?t={launch.new()}"
    if open_browser:
        page = _launch_page(port_ref[0], launch.new())
        print(f"sameish: {banner}opening your browser. If it doesn't open, use this link (it works once):\n"
              f"  {url}\n(press Ctrl-C to stop)", file=sys.stderr)
        webbrowser.open(page.as_uri())
    else:
        print(f"sameish: {banner}review at {url}\n(the link works once; press Ctrl-C to stop)", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        if page is not None:
            page.unlink(missing_ok=True)
    return 0


def demo_app(base: Path, kind: str = "pair") -> App:
    """The demo session: two made-up machines, or ("new") a freshly reinstalled laptop and a
    snapshot of how it was before."""
    from ..demo import setup, setup_new
    from ..snapshot import load

    if kind == "new":
        world, path = setup_new(base)
        _, snap_machine = load(str(path))
        return App("fresh", str(path), lambda spec: world.inventory("fresh") if spec == "fresh" else load(spec)[0],
                   {"left": world.by_name["fresh"], "right": snap_machine})
    world = setup(base)
    return App("laptop", "desktop", world.inventory, world.machines)


def serve_demo(open_browser: bool = True, port: int = 0, kind: str = "pair") -> int:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="sameish-demo-") as tmp:
        app = demo_app(Path(tmp), kind)
        banner = ("demo: a freshly reinstalled laptop and a snapshot of the old one — " if kind == "new"
                  else "demo with two made-up machines — ")
        return _run_server(app, open_browser, port, banner=banner)


def serve(left: str, right: str | None, open_browser: bool = True, port: int = 0,
          refresh_metadata: bool = False) -> int:
    from ..cli import _load_side, _machines_or_none
    from ..compare import InventoryError

    left, right = ("local", left) if right is None else (left, right)
    print("sameish: comparing machines (this can take a minute)...", file=sys.stderr)
    try:
        app = App(left, right, _load_side, _machines_or_none(left, right), refresh_metadata, terminal=True)
    except (InventoryError, TransportError, OSError, ValueError) as exc:
        print(f"sameish: {exc}", file=sys.stderr)
        return 1
    return _run_server(app, open_browser, port)
