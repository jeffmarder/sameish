import copy
import json

import pytest

from sameish.availability import enrich, reconcilability
from sameish.cli import main
from sameish.compare import compare
from sameish.equivalence import Equivalences
from sameish.session import build_items
from test_compare import LEFT, RIGHT, ix, res


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


def pair():
    left, right = copy.deepcopy(LEFT), copy.deepcopy(RIGHT)
    left["host"]["os"] = {"ID": "arch", "NAME": "Arch"}
    right["host"]["os"] = {"ID": "fedora", "NAME": "Fedora"}
    left["host"]["machine_key"], right["host"]["machine_key"] = "aaaa", "bbbb"
    left["resources"] += [res("package", "vulkan-radeon", "selected", scope="system", status="explicit"),
                          res("package", "noto-fonts-cjk", "selected", scope="system", status="explicit")]
    left["package_index"] = {"helix": ix(), "vulkan-radeon": ix(), "noto-fonts-cjk": ix()}
    right["package_index"] = {"helix": ix(), "mesa-vulkan-drivers": ix()}
    return left, right


def test_store_roundtrip_and_symmetry():
    eqv = Equivalences.load()
    eqv.confirm("arch", ["vulkan-radeon"], "fedora", ["mesa-vulkan-drivers"])
    eqv.save()
    eqv = Equivalences.load()
    assert eqv.lookup("arch", "vulkan-radeon", "fedora") == ["mesa-vulkan-drivers"]
    assert eqv.lookup("fedora", "mesa-vulkan-drivers", "arch") == ["vulkan-radeon"]
    assert eqv.lookup("arch", "vulkan-radeon", "arch") is None
    eqv.confirm("arch", ["vulkan-radeon"], "fedora", ["mesa-vulkan-drivers", "mesa-dri-drivers"])  # replaces
    assert len(eqv.records) == 1
    assert eqv.forget("arch", ["vulkan-radeon"], "fedora") and not eqv.records
    for bad in (("arch", ["-x"], "fedora", ["y"]), ("arch", ["x"], "arch", ["y"]), ("arch", ["x"], "debian", ["y"])):
        with pytest.raises(ValueError):
            eqv.confirm(*bad)


def test_confirmed_counterpart_installed_on_other_side():
    left, right = pair()
    eqv = Equivalences.load()
    eqv.confirm("arch", ["vulkan-radeon"], "fedora", ["mesa-vulkan-drivers"])
    items = {i.key: i for i in build_items(compare(left, right, eqv))}
    item = items["package:vulkan-radeon"]
    assert item.state == "renamed-on-right" and item.detail["confirmed"]
    assert item.detail["candidates"] == ["mesa-vulkan-drivers"]


def test_confirmed_counterpart_not_installed_is_installable():
    left, right = pair()
    eqv = Equivalences.load()
    eqv.confirm("arch", ["noto-fonts-cjk"], "fedora", ["google-noto-sans-cjk-fonts", "google-noto-serif-cjk-fonts"])
    items = build_items(compare(left, right, eqv))
    enrich(items, {"left": left, "right": right}, {"left": None, "right": None}, equivalences=eqv)
    item = next(i for i in items if i.key == "package:noto-fonts-cjk")
    assert item.state == "only-left"
    assert reconcilability(item) == "other-name"
    assert item.detail["availability"]["candidates"] == ["google-noto-sans-cjk-fonts", "google-noto-serif-cjk-fonts"]


def test_cli_same(capsys):
    assert main(["same", "arch:noto-fonts-cjk", "fedora:google-noto-sans-cjk-fonts,google-noto-serif-cjk-fonts"]) == 0
    assert main(["equivalences"]) == 0
    assert "google-noto-serif-cjk-fonts" in capsys.readouterr().out
    assert main(["same", "arch:noto-fonts-cjk", "--forget"]) == 0
    assert Equivalences.load().records == []
    assert main(["same", "arch:x"]) == 2


def test_cli_same_with_gentoo():
    assert main(["same", "arch:helix", "gentoo:app-editors/helix"]) == 0
    assert main(["same", "arch:helix", "fedora:helix"]) == 0
    assert Equivalences.load().lookup("gentoo", "app-editors/helix", "arch") == ["helix"]
    assert main(["same", "gentoo:--ask/x", "arch:helix"]) == 2  # not a Gentoo package name
    assert main(["same", "arch:helix", "--forget"]) == 0  # one side: against every other family
    assert Equivalences.load().records == []


def test_server_equivalence_and_search():
    from test_web import TOKEN, call
    import threading
    from http.server import ThreadingHTTPServer
    from sameish.web.server import App, make_handler

    left, right = pair()
    inv = {"L": left, "R": right}
    app = App("L", "R", loader=lambda spec: copy.deepcopy(inv[spec]))
    port = [0]
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app, TOKEN, port))
    port[0] = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port[0]}"
    try:
        status, body = call(f"{base}/api/search?side=right&q=mesa")
        found = json.loads(body)
        assert status == 200 and found["results"][0] == {"name": "mesa-vulkan-drivers", "description": "",
                                                         "url": "", "installed": True}
        status, body = call(f"{base}/api/equivalence",
                            {"side": "left", "name": "vulkan-radeon", "names": ["mesa-vulkan-drivers"]})
        items = {i["key"]: i for i in json.loads(body)["items"]}
        assert status == 200 and items["package:vulkan-radeon"]["detail"]["confirmed"]
        status, body = call(f"{base}/api/equivalence", {"side": "left", "name": "vulkan-radeon", "names": []})
        items = {i["key"]: i for i in json.loads(body)["items"]}
        assert not items["package:vulkan-radeon"]["detail"].get("confirmed")
        assert call(f"{base}/api/equivalence", {"side": "up", "name": "x", "names": []})[0] == 400
    finally:
        httpd.shutdown()
        httpd.server_close()
