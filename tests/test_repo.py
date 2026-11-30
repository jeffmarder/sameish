from sameish.repo import (
    arch_index, distro_signals, fedora_index, find_candidates, normalize_name, search, DNF_ROOT_CACHE,
)
from sameish.runner import CommandResult, FixtureRunner

FEDORA = {
    "fd-find": {"name": "fd-find", "url": "https://crates.io/crates/fd-find",
                "description": "Fd is a simple, fast and user-friendly alternative to find"},
    "uv": {"name": "uv", "url": "https://github.com/astral-sh/uv",
           "description": "An extremely fast Python package installer and resolver, written in Rust"},
    "python3-uv": {"name": "python3-uv", "url": "https://github.com/astral-sh/uv",
                   "description": "Importable Python module for uv"},
    "python3-requests": {"name": "python3-requests", "url": "https://requests.readthedocs.io",
                         "description": "HTTP library, written in Python, for human beings"},
    "findutils": {"name": "findutils", "url": "https://www.gnu.org/software/findutils/",
                  "description": "The GNU versions of find utilities (find and xargs)"},
    "brave-browser": {"name": "brave-browser", "url": "https://brave.com", "description": "Brave Web Browser"},
    "fzf": {"name": "fzf", "url": "https://github.com/junegunn/fzf", "description": "A command-line fuzzy finder"},
}


def lookup(pkg, index=FEDORA, providers=None):
    import re
    by_token, by_url = {}, {}
    from sameish.repo import _name_tokens, _project_url, _url
    for n, meta in index.items():
        for t in set(_name_tokens(normalize_name(n))):
            by_token.setdefault(t, set()).add(n)
        u = _url(meta.get("url", ""))
        if _project_url(u):
            by_url.setdefault(u, set()).add(n)
    return find_candidates(pkg, index, providers or {}, by_token, by_url)


def test_matching():
    assert lookup({"name": "fzf"})["status"] == "same-name"
    r = lookup({"name": "fd", "url": "https://github.com/sharkdp/fd",
                "description": "Simple, fast and user-friendly alternative to find"})
    assert (r["status"], r["candidates"]) == ("other-name", ["fd-find"])
    r = lookup({"name": "python-requests", "url": "https://github.com/psf/requests", "description": "x"})
    assert (r["status"], r["candidates"]) == ("other-name", ["python3-requests"])
    r = lookup({"name": "python-uv", "url": "https://github.com/astral-sh/uv", "description": "y"})
    assert r["status"] == "other-name" and "python3-uv" in r["candidates"]
    r = lookup({"name": "brave-bin", "url": "https://brave.com", "description": "Web browser that blocks ads"})
    assert (r["status"], r["candidates"]) == ("possible", ["brave-browser"])  # bare site URL alone proves nothing
    assert lookup({"name": "zed", "url": "https://zed.dev", "description": "A high-performance editor"})["status"] == "not-available"
    r = lookup({"name": "fd", "bins": ["/usr/bin/fd"]}, {"fdx": {"name": "fdx"}}, {"/usr/bin/fd": ["fdx"]})
    assert r["candidates"] == ["fdx"]


def test_normalize():
    assert normalize_name("brave-bin") == "brave"
    assert normalize_name("python3-foo") == normalize_name("python-foo") == "python-foo"
    assert normalize_name("libreoffice-fresh") == "libreoffice"


def test_distro_signals():
    assert distro_signals("arch", "paru", "Feature packed AUR helper", ["git", "pacman"], [])
    assert distro_signals("arch", "reflector", "A Python 3 module and script to retrieve and filter the latest Pacman mirror list.", [], [])
    assert distro_signals("arch", "snap-pac", "Pacman hooks that use snapper", [], ["/usr/share/libalpm/hooks/00-snapper-pre.hook"])
    assert distro_signals("fedora", "rpmconf", "Tool to handle rpmnew and rpmsave files", ["python3-rpm"], [])
    assert distro_signals("fedora", "rpmfusion-free-release", "RPM Fusion (free) Repository Configuration", [],
                          ["/etc/yum.repos.d/rpmfusion-free.repo"])
    assert not distro_signals("arch", "fzf", "Command-line fuzzy finder", ["glibc"], [])
    assert not distro_signals("fedora", "htop", "Interactive process viewer", ["ncurses-libs"], [])
    assert not distro_signals("arch", "pacman", "A library-based package manager", ["pacman"], [])  # not itself
    assert distro_signals("arch", "paru-debug", "Detached debugging symbols for paru", [], [])
    assert distro_signals("fedora", "kitty-debuginfo", "Debug information for package kitty", [], [])
    assert not distro_signals("arch", "debugedit", "Tool to mangle source locations", [], [])


def test_arch_index_and_search():
    si = ("Repository      : extra\nName            : fd\nVersion         : 1\n"
          "Description     : Simple, fast and user-friendly alternative to find\nURL             : https://github.com/sharkdp/fd\n\n"
          "Repository      : extra\nName            : fzf\nDescription     : Fuzzy finder\nURL             : None\n\n")
    runner = FixtureRunner({("pacman", "-Si"): CommandResult((), 0, si, ""),
                            ("pacman", "-F", "--", "usr/bin/fdfind"): CommandResult((), 1, "", "")}, {"pacman"})
    index, err = arch_index(runner)
    assert err is None and index["fzf"]["url"] == "" and index["fd"]["url"].endswith("/fd")
    out = search("arch", runner, [{"name": "fd-find", "url": "https://crates.io/crates/fd-find",
                                   "description": "Fd is a simple, fast and user-friendly alternative to find",
                                   "bins": ["/usr/bin/fdfind"]}])
    assert out["results"]["fd-find"]["candidates"] == ["fd"]


def test_fedora_index_falls_back_and_reports():
    qf = ("--available", "--qf", "%{name}\t%{url}\t%{summary}\n")
    no_cache = CommandResult((), 1, "", 'Cache-only enabled but no cache for repository "fedora"')
    runner = FixtureRunner({("dnf", "repoquery", "-C", *DNF_ROOT_CACHE, *qf): no_cache,
                            ("dnf", "repoquery", "-C", *qf): no_cache}, {"dnf"})
    index, err = fedora_index(runner)
    assert index == {} and "--refresh-metadata" in err
    runner = FixtureRunner({("dnf", "repoquery", "-C", *DNF_ROOT_CACHE, *qf): no_cache,
                            ("dnf", "repoquery", "-C", *qf): CommandResult((), 0, "fzf\t(none)\tFinder\n", "")}, {"dnf"})
    index, err = fedora_index(runner)
    assert err is None and index["fzf"]["url"] == ""


def test_related_names_and_plurals():
    idx = {
        "alsa-sof-firmware": {"name": "alsa-sof-firmware", "url": "https://github.com/thesofproject/sof-bin",
                              "description": "Firmware and topology files for Sound Open Firmware project"},
        "amd-ucode-firmware": {"name": "amd-ucode-firmware", "url": "https://kernel.org",
                               "description": "Microcode updates for AMD CPUs"},
        "hunspell-en-US": {"name": "hunspell-en-US", "url": "", "description": "US English hunspell dictionaries"},
    }
    r = lookup({"name": "sof-firmware", "url": "https://www.sofproject.org/",
                "description": "Sound Open Firmware"}, idx)
    assert r["candidates"] == ["alsa-sof-firmware"]
    r = lookup({"name": "amd-ucode", "description": "Microcode update image for AMD CPUs"}, idx)
    assert (r["status"], r["candidates"]) == ("other-name", ["amd-ucode-firmware"])
    r = lookup({"name": "hunspell-en_us", "description": "US English hunspell dictionaries"}, idx)
    assert (r["status"], r["candidates"]) == ("other-name", ["hunspell-en-US"])


def test_devel_and_debug_packages():
    idx = {"portaudio": {"name": "portaudio", "url": "http://www.portaudio.com/", "description": "Portable audio I/O"},
           "alsa-sof-firmware": {"name": "alsa-sof-firmware", "url": "", "description": "Sound Open Firmware files"},
           "alsa-sof-firmware-debug": {"name": "alsa-sof-firmware-debug", "url": "",
                                       "description": "Sound Open Firmware files (debug)"}}
    assert lookup({"name": "portaudio-devel", "description": "Development files for portaudio"}, idx)["candidates"] == ["portaudio"]
    assert lookup({"name": "sof-firmware", "description": "Sound Open Firmware"}, idx)["candidates"] == ["alsa-sof-firmware"]
