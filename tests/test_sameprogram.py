"""The same program through different package managers (made-up machines)."""

from sameish.compare import compare
from sameish.overview import category, meter
from sameish.sameprogram import match_flatpak, match_program
from sameish.session import build_items
from test_compare import inventory, res
from test_flatpak import app

AREAS = ("packages", "etc-scan", "home-scan", "flatpak")


def pkg(name):
    return res("package", name, "selected", scope="system", status="explicit")


def machine(host, os_id, resources, index):
    inv = inventory(host, os_id, resources, areas=AREAS)
    inv["package_index"] = index
    return inv


def test_matching_evidence():
    assert match_flatpak("com.valvesoftware.Steam", "Steam", "steam", {}) == ("same", "same name")
    assert match_flatpak("com.borgbase.Vorta", "Vorta", "app-backup/vorta-bin", {})[0] == "same"  # category, -bin
    assert match_flatpak("org.kde.krita", "Krita", "krita-git", {}) == ("same", "same name")
    assert match_flatpak("io.missioncenter.MissionCenter", "Mission Center", "mission-center", {})[0] == "same"
    desk = match_flatpak("org.example.Thing", "Thing Pro", "thingy", {"apps": ["org.example.Thing.desktop"]})
    assert desk == ("same", "thingy ships the same desktop app ID (org.example.Thing)")
    assert match_flatpak("com.heroicgameslauncher.hgl", "Heroic", "heroic-games-launcher-bin", {})[0] == "possible"
    assert match_flatpak("io.github.someone.App", "", "app", {}) is None  # a generic last part says nothing
    assert match_flatpak("org.gnome.Calculator", "Calculator", "gnome-calculator", {})[0] == "possible"
    assert match_program("fzf", "fzf", {"bins": ["fzf"]})[0] == "same"
    assert match_program("fzf", "fd", {"bins": ["fd"]}) is None


def test_a_package_here_and_a_flatpak_there_are_one_item():
    left = machine("laptop", "arch", [pkg("steam"), pkg("helix")],
                   {"steam": {"bins": ["steam"], "apps": ["steam.desktop"]}, "helix": {"bins": ["hx"]}})
    right = machine("desktop", "gentoo", [pkg("app-editors/helix"), app("com.valvesoftware.Steam", name="Steam")],
                    {"app-editors/helix": {"bins": ["hx"]}})
    cmp = compare(left, right)
    items = build_items(cmp)
    keys = {i.key: i for i in items}
    assert "package:steam" not in keys and "flatpak:com.valvesoftware.Steam" not in keys
    (same,) = [i for i in items if i.state == "other-manager"]
    assert same.key == "same:package:steam|flatpak:com.valvesoftware.Steam" and same.title == "Steam"
    assert same.left["kind"] == "package" and same.right == {"kind": "flatpak", "id": "com.valvesoftware.Steam",
                                                              "label": "Steam"}
    assert category(same) == "equivalent"
    def equivalent(its):
        return next(a for a in meter(cmp, its)["areas"] if a["area"] == "package")["equivalent"]
    assert equivalent(items) == equivalent([i for i in items if i is not same]) + 1
    assert cmp.to_dict()["schema"] == "sameish.comparison/4"


def test_a_flatpak_here_and_a_dependency_package_there():
    """The other machine needn't have chosen the package: installed is enough."""
    left = machine("laptop", "arch", [app("com.borgbase.Vorta", name="Vorta")], {})
    right = machine("desktop", "fedora", [], {"vorta": {"apps": ["com.borgbase.Vorta.desktop"]}})
    items = build_items(compare(left, right))
    (same,) = [i for i in items if i.state == "other-manager"]
    assert same.left["kind"] == "flatpak" and same.right == {"kind": "package", "id": "vorta", "label": "vorta"}
    assert "desktop app ID" in same.detail["evidence"][0]


def test_a_partly_shared_name_is_only_a_hint():
    left = machine("laptop", "arch", [pkg("heroic-games-launcher-bin")], {"heroic-games-launcher-bin": {}})
    right = machine("desktop", "fedora", [app("com.heroicgameslauncher.hgl", name="Heroic")], {})
    items = {i.key: i for i in build_items(compare(left, right))}
    hint = items["package:heroic-games-launcher-bin"].detail["maybe_also"]
    assert hint == [{"side": "right", "kind": "flatpak", "id": "com.heroicgameslauncher.hgl", "label": "Heroic",
                     "evidence": ["names share “heroic”"]}]
    assert items["flatpak:com.heroicgameslauncher.hgl"].detail["maybe_also"][0]["id"] == "heroic-games-launcher-bin"
    assert not any(i.state == "other-manager" for i in items.values())


def test_a_program_in_local_bin_there():
    left = machine("laptop", "arch", [pkg("fzf")], {"fzf": {"bins": ["fzf"]}})
    right = machine("desktop", "fedora", [res("program", "~/.local/bin/fzf", "candidate", status="binary")], {})
    (same,) = [i for i in build_items(compare(left, right)) if i.state == "other-manager"]
    assert same.right == {"kind": "bin", "id": "fzf", "label": "~/.local/bin/fzf"}


def test_installed_twice_on_one_machine_is_noted_not_counted_or_planned():
    from sameish.plan import build_plan

    left = machine("laptop", "arch", [pkg("steam"), app("com.valvesoftware.Steam", name="Steam"),
                                      res("program", "~/.local/bin/fzf", "candidate", status="binary"), pkg("fzf")],
                   {"steam": {}, "fzf": {"bins": ["fzf"]}})
    right = machine("desktop", "fedora", [pkg("steam"), pkg("fzf")], {"steam": {}, "fzf": {"bins": ["fzf"]}})
    cmp = compare(left, right)
    items = build_items(cmp)
    twice = sorted((i.title, i.state) for i in items if i.state.startswith("twice-on-"))
    assert twice == [("Steam", "twice-on-left"), ("fzf", "twice-on-left")]
    before = meter(cmp, [i for i in items if not i.state.startswith("twice-on-")])
    assert meter(cmp, items) == before  # a fact about one machine, not a difference between two
    for i in items:
        i.view, i.decision = "planned", {"action": "use", "source": cmp.left["machine_key"]}
    plan = build_plan(cmp, [i for i in items if i.state.startswith("twice-on-")], {},
                      {"left": left, "right": right}, {})
    assert plan.ops == [] and any("installed differently" in n for n in plan.notes)
