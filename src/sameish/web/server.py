"""Local web UI server, in the spirit of fish_config.

Binds to 127.0.0.1 only, uses a random per-run token (in the URL the browser
opens, then sent as a header by the page), checks the Host header against
DNS rebinding, and only accepts JSON POSTs. Everything is stdlib.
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
from ..content import ContentError, compare_setting, read_setting
from ..session import (
    DecisionStore, Item, annotate_drift, apply_decisions, build_items, record_agreement, save_last_session,
)
from ..transport import TransportError, run_remote

ASSETS = Path(__file__).parent


def _fp(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:16]


class App:
    """Session state shared by request handlers."""

    def __init__(self, left_spec: str, right_spec: str, loader, machines=None, refresh_metadata: bool = False) -> None:
        self.specs = (left_spec, right_spec)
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
            subs = self._sub_decision_counts()
            return {
                "left": self.cmp.left, "right": self.cmp.right,
                "items": [dict(i.to_dict(), sub_decisions=subs.get(i.key, 0)) for i in self.items],
                "same": {"home": self.cmp.home_same, "packages": self.cmp.packages_both},
                "notes": self.cmp.notes,
            }

    def _sub_decision_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for key in self.store.decisions:
            if "#" in key:
                base = key.split("#", 1)[0]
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

    def detail(self, key: str) -> dict[str, Any]:
        item = self.by_key.get(key)
        if item is None:
            raise KeyError(key)
        out: dict[str, Any] = {"item": item.to_dict()}
        if item.area == "home":
            left = self._content("left", item.title) if item.left else None
            right = self._content("right", item.title) if item.right else None
            errors = [c["error"] for c in (left, right) if c and c.get("error")]
            out["errors"] = errors
            files = compare_setting(None if left and left.get("error") else left,
                                    None if right and right.get("error") else right)
            mk = (self.cmp.left["machine_key"], self.cmp.right["machine_key"])
            for f in files:
                for e in f.get("entries", []):
                    e["sub_key"] = f"{item.key}#{f['name']}::{e['key']}"
                    e["fingerprint"] = _fp({mk[0]: e["left"], mk[1]: e["right"]})
                    d = self.store.decisions.get(e["sub_key"])
                    e["decision"] = d if d and d.get("fingerprint") == e["fingerprint"] else None
                    e["decision_stale"] = bool(d) and e["decision"] is None
            out["files"] = files
            out["partial"] = any(c.get("partial") for c in (left, right) if c)
        elif item.area == "package":
            out["packages"] = self._package_detail(item)
        return out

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
        for op, d in zip(plan.ops, out["ops"]):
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
        return out

    def start_apply(self, allow_removals: bool) -> dict[str, Any]:
        from ..apply import apply_plan

        with self.lock:
            if self.job and self.job["state"] == "running":
                raise ValueError("an apply is already running")
            plan = getattr(self, "last_plan", None)
            if plan is None:
                raise ValueError("review the plan first")
            job = {"state": "running", "log": [], "done": 0, "failed": 0, "error": None}
            self.job = job

        def run() -> None:
            try:
                outcomes = apply_plan(plan, self.machines, allow_removals=allow_removals, echo=job["log"].append)
                job["done"] = sum(1 for o in outcomes if o.ok)
                job["failed"] = sum(1 for o in outcomes if not o.ok)
                job["log"].append("Inspecting both machines again…")
                self.refresh()
                job["log"].append("Done.")
            except Exception as exc:  # noqa: BLE001 - report to the page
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
        except Exception as exc:  # noqa: BLE001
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
            for entry in payload.get("items", []):
                key = entry.get("key") if isinstance(entry, dict) else None
                if not isinstance(key, str):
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


def make_handler(app: App, token: str, port_ref: list[int]):
    page = None

    def render_page() -> bytes:
        nonlocal page
        if page is None:
            html = (ASSETS / "index.html").read_text()
            html = html.replace("/*CSS*/", (ASSETS / "app.css").read_text())
            html = html.replace("/*JS*/", (ASSETS / "app.js").read_text())
            page = html.encode()
        return page

    class Handler(BaseHTTPRequestHandler):
        server_version = "sameish"

        def log_message(self, fmt, *args):  # quiet by default
            pass

        def _host_ok(self) -> bool:
            host = self.headers.get("Host", "")
            return host in (f"127.0.0.1:{port_ref[0]}", f"localhost:{port_ref[0]}")

        def _token_ok(self, query: dict[str, list[str]]) -> bool:
            given = self.headers.get("X-Sameish-Token") or (query.get("t") or [""])[0]
            return hmac.compare_digest(given, token)

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; img-src data:")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, obj: Any) -> None:
            self._send(status, json.dumps(obj).encode(), "application/json")

        def do_GET(self) -> None:
            url = urlparse(self.path)
            query = parse_qs(url.query)
            if not self._host_ok() or not self._token_ok(query):
                return self._send(HTTPStatus.FORBIDDEN, b"forbidden", "text/plain")
            try:
                if url.path == "/":
                    return self._send(HTTPStatus.OK, render_page(), "text/html; charset=utf-8")
                if url.path == "/api/session":
                    return self._json(HTTPStatus.OK, app.session())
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
            if not self._host_ok() or not self._token_ok({}):
                return self._send(HTTPStatus.FORBIDDEN, b"forbidden", "text/plain")
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self._send(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, b"json only", "text/plain")
            length = min(int(self.headers.get("Content-Length") or 0), 1_000_000)
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "bad json"})
            try:
                if url.path == "/api/decide":
                    if payload.get("action") not in ("use", "different", "ignore", "clear"):
                        return self._json(HTTPStatus.BAD_REQUEST, {"error": "bad action"})
                    if payload.get("action") == "use" and payload.get("source") not in ("left", "right"):
                        return self._json(HTTPStatus.BAD_REQUEST, {"error": "use needs a source"})
                    return self._json(HTTPStatus.OK, app.decide(payload))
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


def _run_server(app: App, open_browser: bool, port: int, banner: str = "") -> int:
    token = secrets.token_urlsafe(24)
    port_ref = [0]
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app, token, port_ref))
    port_ref[0] = httpd.server_address[1]
    url = f"http://127.0.0.1:{port_ref[0]}/?t={token}"
    print(f"sameish: {banner}review at {url}\n(press Ctrl-C to stop)", file=sys.stderr)
    if open_browser:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def serve_demo(open_browser: bool = True, port: int = 0) -> int:
    import tempfile

    from ..demo import setup

    with tempfile.TemporaryDirectory(prefix="sameish-demo-") as tmp:
        world = setup(Path(tmp))
        app = App("laptop", "desktop", world.inventory, world.machines)
        return _run_server(app, open_browser, port, banner="demo with two made-up machines — ")


def serve(left: str, right: str | None, open_browser: bool = True, port: int = 0,
          refresh_metadata: bool = False) -> int:
    from ..cli import _load_side, _machines_or_none
    from ..compare import InventoryError

    left, right = ("local", left) if right is None else (left, right)
    print("sameish: comparing machines (this can take a minute)...", file=sys.stderr)
    try:
        app = App(left, right, _load_side, _machines_or_none(left, right), refresh_metadata)
    except (InventoryError, TransportError, OSError, ValueError) as exc:
        print(f"sameish: {exc}", file=sys.stderr)
        return 1
    return _run_server(app, open_browser, port)
