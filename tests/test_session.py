import copy
import stat

import pytest

from sameish.compare import compare
from sameish.session import (
    DecisionStore, apply_decisions, build_items, load_last_session, resolve, save_last_session,
)
from test_compare import LEFT, RIGHT, ix, res


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    return tmp_path / "state" / "sameish"


def pair():
    left = copy.deepcopy(LEFT)
    right = copy.deepcopy(RIGHT)
    left["host"]["machine_key"] = "aaaa"
    right["host"]["machine_key"] = "bbbb"
    left["resources"] += [res("package", "brave-bin", "selected", scope="system", status="explicit"),
                          res("package", "fd", "selected", scope="system", status="explicit")]
    right["resources"] += [res("package", "brave-browser", "selected", scope="system", status="explicit")]
    left["package_index"] = {"helix": ix(bins=["hx"]), "fd": ix(bins=["fd"]),
                             "brave-bin": ix(bins=["brave"], apps=["brave-browser.desktop"])}
    right["package_index"] = {"helix": ix(bins=["hx"]),
                              "brave-browser": ix(bins=["brave-browser"], apps=["brave-browser.desktop"])}
    return left, right


def session(left, right):
    cmp = compare(left, right)
    items = build_items(cmp)
    store = DecisionStore.for_peers(cmp.left, cmp.right)
    apply_decisions(items, store)
    return cmp, items, store


def by_key(items):
    return {i.key: i for i in items}


def test_items_have_stable_keys_and_states():
    _, items, _ = session(*pair())
    k = by_key(items)
    assert k["home:~/.config/htop"].state == "differs"
    assert k["home:~/.config/zed"].state == "only-left"
    assert k["package:fd"].state == "only-left"
    assert k["service:libvirtd.service"].state == "only-left"
    assert k["stow:helix"].state == "linked-only-right"
    # Chosen on both machines under different names: one item, not two.
    assert k["package:brave-bin|brave-browser"].state == "chosen-both-renamed"
    assert "package:brave-browser" not in k


def test_decision_lifecycle(state):
    left, right = pair()
    _cmp, items, store = session(left, right)
    k = by_key(items)
    store.decide(k["package:fd"], "use", source="aaaa")
    store.decide(k["home:~/.config/htop"], "different")
    store.decide(k["service:libvirtd.service"], "ignore")
    store.save()
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.path.parent.stat().st_mode) == 0o700

    _, items, _ = session(left, right)
    k = by_key(items)
    assert k["package:fd"].view == "planned"
    assert k["home:~/.config/htop"].view == "accepted"
    assert k["service:libvirtd.service"].view == "ignored"
    assert k["home:~/.config/kate"].view == "open"

    # The accepted difference resurfaces when either side changes.
    right["resources"][0]["attrs"]["contents"] = {"htoprc": "sha256:ccc"}
    _, items, _ = session(left, right)
    assert by_key(items)["home:~/.config/htop"].view == "changed"


def test_decisions_follow_machines_not_order():
    left, right = pair()
    _, items, store = session(left, right)
    store.decide(by_key(items)["package:fd"], "use", source="aaaa")
    store.save()
    _, items, _ = session(right, left)  # compared from the other machine's point of view
    assert by_key(items)["package:fd"].view == "planned"


def test_clear_and_resolve():
    left, right = pair()
    cmp, items, store = session(left, right)
    save_last_session(cmp, items)
    last = load_last_session()["items"]
    assert [i["key"] for i in resolve(last, "fd")] == ["package:fd"]
    assert [i["key"] for i in resolve(last, "brave-browser")] == ["package:brave-bin|brave-browser"]
    assert [i["key"] for i in resolve(last, "htop")] == ["home:~/.config/htop"]
    assert resolve(last, "nope") == []
    store.decide(by_key(items)["package:fd"], "ignore")
    assert store.clear("package:fd") and not store.clear("package:fd")


def test_use_requires_source():
    _, items, store = session(*pair())
    with pytest.raises(ValueError):
        store.decide(items[0], "use")
    with pytest.raises(ValueError):
        store.decide(items[0], "delete-everything")


def _session_with_drift(left, right):
    from sameish.session import annotate_drift, record_agreement
    cmp = compare(left, right)
    items = build_items(cmp)
    store = DecisionStore.for_peers(cmp.left, cmp.right)
    apply_decisions(items, store)
    annotate_drift(items, store)
    record_agreement(cmp, store)
    store.save()
    return {i.key: i for i in items}


def test_drift_against_last_agreement():
    left, right = pair()
    left["resources"].append(res("package", "zsh", "selected", scope="system", status="explicit"))
    right["resources"].append(res("package", "zsh", "selected", scope="system", status="explicit"))
    first = _session_with_drift(left, right)
    assert all("drift" not in i.detail for i in first.values())  # first contact: no history

    # kdeglobals and .gitconfig were the same; now each changes on one machine.
    def set_fp(inv, ident, fp):
        next(r for r in inv["resources"] if r["id"] == ident)["attrs"]["fingerprint"] = fp
    set_fp(right, "~/.config/kdeglobals", "sha256:new")
    set_fp(left, "~/.gitconfig", "sha256:mine")
    set_fp(right, "~/.gitconfig", "sha256:theirs")
    right["resources"] = [r for r in right["resources"] if r["id"] != "zsh"]  # dropped on the desktop
    items = _session_with_drift(left, right)
    assert items["home:~/.config/kdeglobals"].detail["drift"]["changed"] == "right"
    assert items["home:~/.gitconfig"].detail["drift"]["changed"] == "both"
    zsh = items["package:zsh"].detail["drift"]
    assert zsh["changed"] == "right" and zsh["removed"]
    assert "drift" not in items["home:~/.config/htop"].detail  # never agreed: direction unknown

    # Same result when the comparison runs from the other machine.
    flipped = _session_with_drift(right, left)
    assert flipped["home:~/.config/kdeglobals"].detail["drift"]["changed"] == "left"


def test_agreement_keeps_first_date_until_value_changes():
    from sameish.session import record_agreement
    left, right = pair()
    cmp = compare(left, right)
    store = DecisionStore.for_peers(cmp.left, cmp.right)
    assert record_agreement(cmp, store) > 0
    at = store.data["agreed"]["home:~/.config/kdeglobals"]["at"]
    assert record_agreement(cmp, store) == 0
    assert store.data["agreed"]["home:~/.config/kdeglobals"]["at"] == at
