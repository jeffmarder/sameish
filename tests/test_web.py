import copy
import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from sameish.web.server import App, make_handler
from test_compare import LEFT, RIGHT

TOKEN = "test-token"


def call(url, body=None, token=TOKEN, ctype="application/json", host=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None)
    if token:
        req.add_header("X-Sameish-Token", token)
    if body is not None:
        req.add_header("Content-Type", ctype)
    if host:
        req.add_header("Host", host)
    try:
        with urllib.request.urlopen(req) as res:
            return res.status, res.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def test_overview(server):
    status, body = call(f"{server}/api/overview")
    data = json.loads(body)
    assert status == 200 and data["meter"]["total"]["counted"] > 0 and isinstance(data["diary"]["events"], list)


def test_page_and_session(server):
    status, body = call(f"{server}/")
    assert status == 200 and b"sameish" in body and b"/*JS*/" not in body
    assert b'<script nonce="' in body
    status, body = call(f"{server}/api/session")
    data = json.loads(body)
    assert status == 200 and data["left"]["hostname"] == "laptop"
    assert any(i["key"] == "home:~/.config/htop" for i in data["items"])


def raw(url, method="GET", headers=None, body=None):
    import http.client
    from urllib.parse import urlparse
    u = urlparse(url)
    conn = http.client.HTTPConnection(u.hostname, u.port)
    conn.request(method, u.path + (f"?{u.query}" if u.query else ""), body=body, headers=headers or {})
    res = conn.getresponse()
    out = (res.status, dict(res.getheaders()), res.read())
    conn.close()
    return out


def test_one_time_launch_code_then_cookie(launch_server):
    base, code = launch_server
    status, headers, body = raw(f"{base}/?t={code}")
    # Not a redirect (a redirect would lose the SameSite=Strict cookie after the file:// launch
    # page): a page that sets the cookie and navigates from Sameish's own origin, keeping a deep
    # link's fragment (#item=…, #plan).
    assert status == 200 and b"location.replace('/' + location.hash)" in body and "Location" not in headers
    cookie = headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    session = cookie.split(";")[0]
    assert raw(f"{base}/?t={code}")[0] == 403  # a launch code works once
    assert raw(f"{base}/api/session", headers={"Cookie": session})[0] == 200
    assert raw(f"{base}/api/session")[0] == 403
    assert raw(f"{base}/api/session", headers={"Cookie": "sameish_session=wrong"})[0] == 403
    # POSTs need the page's header as well as the cookie (no cross-site form or fetch can set it).
    body = json.dumps({"action": "ignore", "items": []})
    ct = {"Content-Type": "application/json"}
    assert raw(f"{base}/api/decide", "POST", {"Cookie": session, **ct}, body)[0] == 403
    assert raw(f"{base}/api/decide", "POST", {"Cookie": session, "X-Sameish": "1", **ct}, body)[0] == 200


def test_launch_form_post(launch_server):
    base, code = launch_server
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    status, headers, _ = raw(f"{base}/launch", "POST", form, f"t={code}")
    assert status == 200 and "sameish_session=" in headers["Set-Cookie"]
    assert raw(f"{base}/launch", "POST", form, f"t={code}")[0] == 403


def test_malformed_requests(server):
    hdr = {"X-Sameish-Token": TOKEN, "Content-Type": "application/json"}
    assert raw(f"{server}/api/decide", "POST", {**hdr, "Content-Length": "-1"}, None)[0] == 400
    assert raw(f"{server}/api/decide", "POST", hdr, "[1, 2]")[0] == 400
    assert raw(f"{server}/api/session", headers={"X-Sameish-Token": "tökén"})[0] == 403


@pytest.fixture
def launch_server(tmp_path, monkeypatch):
    from sameish.web.server import Launch
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    left, right = copy.deepcopy(LEFT), copy.deepcopy(RIGHT)
    left["host"]["machine_key"], right["host"]["machine_key"] = "aaaa", "bbbb"
    inv = {"L": left, "R": right}
    app = App("L", "R", loader=lambda spec: copy.deepcopy(inv[spec]))
    launch = Launch()
    port_ref = [0]
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app, "session-secret", port_ref, launch))
    port_ref[0] = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port_ref[0]}", launch.new()
    httpd.shutdown()
    httpd.server_close()


def test_requires_token_and_local_host(server):
    assert call(f"{server}/api/session", token=None)[0] == 403
    assert call(f"{server}/api/overview", token=None)[0] == 403
    assert call(f"{server}/api/session", token="wrong")[0] == 403
    assert call(f"{server}/api/session", host="evil.example:80")[0] == 403


def test_post_must_be_json(server):
    status, _ = call(f"{server}/api/decide", {"action": "ignore", "items": []}, ctype="text/plain")
    assert status == 415


def test_decide_and_sub_decide(server):
    status, body = call(f"{server}/api/decide",
                        {"action": "use", "source": "left", "items": [{"key": "package:helix"}, {"key": "nope"}]})
    assert status == 200
    status, body = call(f"{server}/api/decide",
                        {"action": "use", "source": "right",
                         "items": [{"key": "home:~/.config/htop#htoprc::tree_view", "fingerprint": "f00"}]})
    assert json.loads(body)["done"] == ["home:~/.config/htop#htoprc::tree_view"]
    data = json.loads(call(f"{server}/api/session")[1])
    htop = next(i for i in data["items"] if i["key"] == "home:~/.config/htop")
    assert htop["sub_decisions"] == 1
    assert call(f"{server}/api/decide", {"action": "use", "items": []})[0] == 400  # use needs a source
    assert call(f"{server}/api/decide", {"action": "rm -rf", "items": []})[0] == 400


def test_item_detail(server):
    status, body = call(f"{server}/api/item?key=" + urllib.request.quote("home:~/.config/htop"))
    assert status == 200
    detail = json.loads(body)
    assert detail["item"]["key"] == "home:~/.config/htop"
    assert detail["errors"]  # saved/fake inventories have no content source
    assert call(f"{server}/api/item?key=nope")[0] == 404


def test_choose_one_file_of_a_folder(server):
    status, body = call(f"{server}/api/decide", {"action": "use", "source": "left",
                                                 "items": [{"key": "home:~/.config/htop", "file": "htoprc"}]})
    assert status == 200 and json.loads(body)["done"] == ["home:~/.config/htop#file:htoprc"]
    data = json.loads(call(f"{server}/api/session")[1])
    assert next(i for i in data["items"] if i["key"] == "home:~/.config/htop")["sub_decisions"] == 1
    status, body = call(f"{server}/api/decide", {"action": "clear", "items": [{"key": "home:~/.config/htop#file:htoprc"}]})
    assert json.loads(body)["done"] == ["home:~/.config/htop#file:htoprc"]



def test_plan_count_leaves_out_choices_already_carried_out(tmp_path, monkeypatch):
    """A per-file choice whose file is the same on both machines now (copied earlier) isn't counted
    in "Plan & apply (N)": the plan has nothing left to do for it."""
    from sameish.web.server import demo_app

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    app = demo_app(tmp_path / "demo")
    item = next(i for i in app.items if i.area == "home" and (i.detail or {}).get("changed"))
    differing = item.detail["changed"][0]
    for rel in (differing, "already-the-same.conf"):
        app.store.decisions[f"{item.key}#file:{rel}"] = {"action": "use", "file": rel, "source": "x"}
    app.store.decisions[f"{item.key}#file:kept.conf"] = {"action": "accept", "file": "kept.conf"}
    row = next(i for i in app.session()["items"] if i["key"] == item.key)
    assert row["sub_decisions"] == 3 and row["sub_pending"] == 1
    # Not every file could be listed on one machine: a file missing from that list might exist.
    res = next(r for r in app.inv["left"]["resources"] if r.get("id") == item.title)
    res["attrs"]["contents_partial"] = True
    row = next(i for i in app.session()["items"] if i["key"] == item.key)
    assert row["sub_pending"] == 2
    # A file listed, and the same, on both machines is done even so.
    for side in ("left", "right"):
        r = next(r for r in app.inv[side]["resources"] if r.get("id") == item.title)
        r["attrs"]["contents"]["copied.conf"] = "f00d"
    app.store.decisions[f"{item.key}#file:copied.conf"] = {"action": "use", "file": "copied.conf", "source": "x"}
    row = next(i for i in app.session()["items"] if i["key"] == item.key)
    assert row["sub_pending"] == 2
