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


def ix(url="", bins=(), apps=()):
    return {"url": url, "bins": list(bins), "apps": list(apps)}


def test_package_matching_across_distributions():
    from sameish.compare import match_package
    other = {
        "fd-find": ix("https://github.com/sharkdp/fd", ["fdfind"]),
        "brave-browser": ix("https://brave.com", ["brave-browser"], ["brave-browser.desktop"]),
        "vim-enhanced": ix("http://www.vim.org/", ["vim", "rvim"]),
        "kate": ix("https://kde.org", ["kate"]),
        "neovim": ix("https://neovim.io/", ["nvim"]),
    }
    assert match_package("neovim", ix(), other).status == "same-name"
    m = match_package("brave-bin", ix("https://brave.com/", ["brave"], ["brave-browser.desktop"]), other)
    assert (m.status, m.candidates) == ("other-name", ["brave-browser"])
    m = match_package("vim", ix("https://www.vim.org", ["vim", "xxd"]), other)
    assert (m.status, m.candidates) == ("other-name", ["vim-enhanced"])
    # Same upstream but a different executable name: only a weak match.
    m = match_package("fd", ix("https://github.com/sharkdp/fd/", ["fd"]), other)
    assert (m.status, m.candidates) == ("possible", ["fd-find"])
    # Arch's kate also ships kwrite; kwrite alone elsewhere is not kate.
    no_kate = {k: v for k, v in other.items() if k != "kate"}
    no_kate["kwrite"] = ix("https://kate-editor.org", ["kwrite"], ["org.kde.kwrite.desktop"])
    m = match_package("kate", ix("https://kate-editor.org", ["kate", "kwrite"],
                                 ["org.kde.kate.desktop", "org.kde.kwrite.desktop"]), no_kate)
    assert (m.status, m.candidates) == ("possible", ["kwrite"])
    # A shared family website alone is not evidence.
    assert match_package("dolphin", ix("https://kde.org", ["dolphin"]), other).status == "missing"


def test_compare_packages_uses_the_other_side_index():
    left = copy.deepcopy(LEFT)
    left["resources"].append(res("package", "brave-bin", "selected", scope="system", status="explicit"))
    left["package_index"] = {"helix": ix(bins=["hx"]), "brave-bin": ix(bins=["brave"], apps=["brave-browser.desktop"])}
    right = copy.deepcopy(RIGHT)
    right["resources"].append(res("package", "zsh", "selected", scope="system", status="explicit"))
    right["package_index"] = {"helix": ix(bins=["hx"]), "brave-browser": ix(apps=["brave-browser.desktop"]),
                              "zsh": ix(bins=["zsh"])}
    c = compare(left, right)
    assert c.packages_both == 1  # helix
    (m,) = c.package_matches_left
    assert (m.name, m.status, m.candidates) == ("brave-bin", "other-name", ["brave-browser"])
    (m,) = c.package_matches_right
    assert (m.name, m.status) == ("zsh", "missing")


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
