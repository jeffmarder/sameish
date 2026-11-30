import copy

import pytest

from sameish.compare import InventoryError, compare, validate
from sameish.model import SCHEMA


def res(kind, ident, classification="unclassified", scope="user", status="present", **attrs):
    return {"kind": kind, "id": ident, "provider": "home", "scope": scope,
            "classification": classification, "status": status, "evidence": [], "attrs": attrs}


ALL_AREAS = ("packages", "etc-scan", "home-scan")


def inventory(hostname, os_id, resources, areas=ALL_AREAS, warnings=()):
    return {"schema": SCHEMA, "generator": "test",
            "host": {"hostname": hostname, "os": {"ID": os_id, "NAME": os_id.title()}},
            "resources": resources, "coverage": [{"area": a, "counts": {}, "notes": []} for a in areas],
            "warnings": list(warnings)}


LEFT = inventory("laptop", "arch", [
    res("config-dir", "~/.config/htop", contents={"htoprc": "sha256:aaa"}),
    res("config-dir", "~/.config/kate", contents={"katerc": "sha256:1", "sessions/a": "sha256:2"}),
    res("config-file", "~/.config/kdeglobals", fingerprint="sha256:same"),
    res("config-file", "~/.gitconfig", "candidate", fingerprint="sha256:g1"),
    res("config-dir", "~/.config/zed", contents={"settings.json": "sha256:z"}),
    res("config-dir", "~/.config/BraveSoftware", "sensitive", status="app-profile"),
    res("managed-link", "~/.config/kitty/kitty.conf", "selected", status="stow", package="kitty"),
    res("service-link", "/etc/systemd/system/multi-user.target.wants/libvirtd.service", "candidate",
        scope="system", unit="libvirtd.service", wanted_by="multi-user.target", unit_scope="system"),
    res("package", "helix", "selected", scope="system", status="explicit"),
])

RIGHT = inventory("desktop", "fedora", [
    res("config-dir", "~/.config/htop", contents={"htoprc": "sha256:bbb"}),
    res("config-dir", "~/.config/kate", contents={"katerc": "sha256:1", "sessions/b": "sha256:3"}),
    res("config-file", "~/.config/kdeglobals", fingerprint="sha256:same"),
    res("config-file", "~/.gitconfig", "candidate", fingerprint="sha256:g1"),
    res("config-dir", "~/.config/BraveSoftware", "sensitive", status="app-profile"),
    res("config-dir", "~/.config/gnome-boxes", contents={"x": "sha256:x"}),
    res("managed-link", "~/.config/helix/config.toml", "selected", status="stow", package="helix"),
    res("package", "helix", "selected", scope="system", status="explicit"),
])


def test_home_differences():
    c = compare(LEFT, RIGHT)
    diffs = {d.id: d for d in c.differing}
    assert diffs["~/.config/htop"].changed == ["htoprc"]
    assert diffs["~/.config/kate"].only_left == ["sessions/a"]
    assert diffs["~/.config/kate"].only_right == ["sessions/b"]
    assert c.home_same == 2  # kdeglobals, .gitconfig: defaults cancel out
    assert c.home_only_left == ["~/.config/zed"]
    assert c.home_only_right == ["~/.config/gnome-boxes"]
    assert not any("BraveSoftware" in i for i in c.home_only_left + c.home_only_right)


def test_stow_and_services():
    c = compare(LEFT, RIGHT)
    assert c.stow_only_left == ["kitty"] and c.stow_only_right == ["helix"]
    assert c.services_only_left == ["libvirtd.service"]


def test_packages_only_compared_within_a_distribution():
    c = compare(LEFT, RIGHT)
    assert c.packages_only_left is None
    assert any("cross-distribution" in n for n in c.notes)
    same_distro = copy.deepcopy(RIGHT)
    same_distro["host"]["os"]["ID"] = "arch"
    same_distro["resources"].append(res("package", "zsh", "selected", scope="system", status="explicit"))
    c = compare(LEFT, same_distro)
    assert c.packages_only_left == [] and c.packages_only_right == ["zsh"]


def test_missing_fingerprints_are_not_assumed_equal():
    a = inventory("a", "arch", [res("config-file", "~/.foo", "candidate")])
    b = inventory("b", "arch", [res("config-file", "~/.foo", "candidate")])
    (d,) = compare(a, b).differing
    assert d.partial


@pytest.mark.parametrize("bad", [
    [], {"schema": "other/1"}, {"schema": "sameish.inventory/9", "resources": [], "host": {}},
    {"schema": SCHEMA, "resources": [{"id": 1}], "host": {}},
    {"schema": SCHEMA, "resources": [], "host": None},
])
def test_validate_rejects_untrusted_input(bad):
    with pytest.raises(InventoryError):
        validate(bad, "remote")


def test_only_areas_inspected_on_both_sides_are_compared():
    right = copy.deepcopy(RIGHT)
    right["coverage"] = [{"area": "home-scan", "counts": {}, "notes": []}]
    right["warnings"] = ["no package provider for this OS yet"]
    c = compare(LEFT, right)
    assert c.services_only_left == []  # desktop /etc not inspected: no false "only on laptop"
    assert any("services not compared" in n for n in c.notes)
    assert any(n.startswith("desktop: no package provider") for n in c.notes)
    assert c.differing  # home still compared
