import copy
import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from sameish.web.server import App, make_handler
from test_compare import LEFT, RIGHT

TOKEN = "test-token"


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    left, right = copy.deepcopy(LEFT), copy.deepcopy(RIGHT)
    left["host"]["machine_key"], right["host"]["machine_key"] = "aaaa", "bbbb"
    inv = {"L": left, "R": right}
    app = App("L", "R", loader=lambda spec: copy.deepcopy(inv[spec]))
    port_ref = [0]
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app, TOKEN, port_ref))
    port_ref[0] = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port_ref[0]}"
    httpd.shutdown()
    httpd.server_close()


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


def test_page_and_session(server):
    status, body = call(f"{server}/?t={TOKEN}", token=None)
    assert status == 200 and b"sameish" in body and b"/*JS*/" not in body
    status, body = call(f"{server}/api/session")
    data = json.loads(body)
    assert status == 200 and data["left"]["hostname"] == "laptop"
    assert any(i["key"] == "home:~/.config/htop" for i in data["items"])


def test_requires_token_and_local_host(server):
    assert call(f"{server}/api/session", token=None)[0] == 403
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
