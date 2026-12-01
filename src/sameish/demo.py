"""A self-contained demo: two made-up machines ("laptop" on Arch, "desktop" on Fedora) in a
temporary directory, for trying the UI and for screenshots. Nothing here touches the real
system or the user's state: homes and roots are temporary directories, package managers are
simulated, and the decision state lives in the same temporary directory."""

from __future__ import annotations

import hashlib
import os
import shlex
import sys
from pathlib import Path
from typing import Any

from .inspection import inspect
from .machine import LocalMachine
from .runner import CommandResult, FixtureRunner

# name: (description, url, programs, apps)
CATALOG: dict[str, dict[str, tuple[str, str, list[str], list[str]]]] = {
    "arch": {
        "firefox": ("Fast, private web browser", "https://www.mozilla.org/firefox/", ["firefox"], ["firefox.desktop"]),
        "git": ("The fast distributed version control system", "https://git-scm.com/", ["git"], []),
        "neovim": ("Fork of Vim aiming to improve user experience", "https://neovim.io", ["nvim"], ["nvim.desktop"]),
        "fzf": ("Command-line fuzzy finder", "https://github.com/junegunn/fzf", ["fzf"], []),
        "ripgrep": ("A search tool that combines ag with grep", "https://github.com/BurntSushi/ripgrep", ["rg"], []),
        "fd": ("Simple, fast and user-friendly alternative to find", "https://github.com/sharkdp/fd", ["fd"], []),
        "bat": ("Cat clone with syntax highlighting and git integration", "https://github.com/sharkdp/bat", ["bat"], []),
        "htop": ("Interactive process viewer", "https://htop.dev/", ["htop"], ["htop.desktop"]),
        "btop": ("A monitor of system resources", "https://github.com/aristocratos/btop", ["btop"], []),
        "kitty": ("A modern, hackable, featureful, OpenGL-based terminal emulator", "https://sw.kovidgoyal.net/kitty/", ["kitty"], ["kitty.desktop"]),
        "tmux": ("Terminal multiplexer", "https://github.com/tmux/tmux", ["tmux"], []),
        "syncthing": ("Open Source Continuous Replication / Cluster Synchronization Thing", "https://syncthing.net/", ["syncthing"], []),
        "obs-studio": ("Free, open source software for live streaming and recording", "https://obsproject.com", ["obs"], ["com.obsproject.Studio.desktop"]),
        "zed": ("A high-performance, multiplayer code editor", "https://zed.dev", ["zeditor"], ["dev.zed.Zed.desktop"]),
        "vulkan-radeon": ("Open-source Vulkan driver for AMD GPUs", "https://www.mesa3d.org/", [], []),
        "noto-fonts-cjk": ("Google Noto CJK fonts", "https://www.google.com/get/noto/help/cjk/", [], []),
        "paru": ("Feature packed AUR helper", "https://github.com/morganamilo/paru", ["paru"], []),
        "reflector": ("A Python 3 module and script to retrieve and filter the latest Pacman mirror list.", "https://xyne.dev/projects/reflector", ["reflector"], []),
        "zsh": ("A very advanced and programmable command interpreter (shell) for UNIX", "https://www.zsh.org/", ["zsh"], []),
        "thunderbird": ("Standalone mail and news reader from mozilla.org", "https://www.thunderbird.net/", ["thunderbird"], ["org.mozilla.Thunderbird.desktop"]),
        "starship": ("The cross-shell prompt for astronauts", "https://starship.rs", ["starship"], []),
        "mesa": ("Open-source OpenGL drivers", "https://www.mesa3d.org/", [], []),
    },
    "fedora": {
        "firefox": ("Mozilla Firefox Web browser", "https://www.mozilla.org/firefox/", ["firefox"], ["firefox.desktop"]),
        "git": ("Fast Version Control System", "https://git-scm.com/", ["git"], []),
        "neovim": ("Vim-fork focused on extensibility and agility", "https://neovim.io/", ["nvim"], ["nvim.desktop"]),
        "fzf": ("A command-line fuzzy finder written in Go", "https://github.com/junegunn/fzf", ["fzf"], []),
        "ripgrep": ("Line oriented search tool using Rust's regex library", "https://github.com/BurntSushi/ripgrep", ["rg"], []),
        "fd-find": ("Fd is a simple, fast and user-friendly alternative to find", "https://crates.io/crates/fd-find", ["fd"], []),
        "bat": ("Cat(1) clone with wings", "https://crates.io/crates/bat", ["bat"], []),
        "htop": ("Interactive process viewer", "https://htop.dev", ["htop"], ["htop.desktop"]),
        "btop": ("Modern and colorful command line resource monitor that shows usage and stats", "https://github.com/aristocratos/btop", ["btop"], []),
        "kitty": ("Cross-platform, fast, feature full, GPU based terminal emulator", "https://sw.kovidgoyal.net/kitty/", ["kitty"], ["kitty.desktop"]),
        "tmux": ("A terminal multiplexer", "https://tmux.github.io/", ["tmux"], []),
        "syncthing": ("Continuous File Synchronization", "https://syncthing.net/", ["syncthing"], []),
        "thunderbird": ("Mozilla Thunderbird mail/newsgroup client", "https://www.thunderbird.net/", ["thunderbird"], ["org.mozilla.Thunderbird.desktop"]),
        "starship": ("Minimal, blazing-fast, and infinitely customizable prompt for any shell", "https://starship.rs", ["starship"], []),
        "rpmconf": ("Tool to handle rpmnew and rpmsave files", "https://github.com/xsuchy/rpmconf", ["rpmconf"], []),
        "tailscale": ("The easiest, most secure way to use WireGuard and 2FA", "https://tailscale.com", ["tailscale"], []),
        "mesa-vulkan-drivers": ("Mesa Vulkan drivers", "https://mesa3d.org", [], []),
        "google-noto-sans-cjk-fonts": ("Google Noto Sans CJK Fonts", "https://github.com/notofonts/noto-cjk", [], []),
        "google-noto-serif-cjk-fonts": ("Google Noto Serif CJK Fonts", "https://github.com/notofonts/noto-cjk", [], []),
        "zsh": ("Powerful interactive shell", "https://zsh.sourceforge.io/", ["zsh"], []),
        "obs-studio": ("Open Broadcaster Software Studio", "https://obsproject.com/", ["obs"], ["com.obsproject.Studio.desktop"]),
    },
}

INITIAL = {
    "laptop": {"firefox", "git", "neovim", "fzf", "ripgrep", "fd", "bat", "htop", "btop", "kitty", "tmux",
               "syncthing", "obs-studio", "zed", "vulkan-radeon", "noto-fonts-cjk", "paru", "reflector", "zsh"},
    "desktop": {"firefox", "git", "neovim", "fzf", "ripgrep", "bat", "htop", "btop", "kitty",
                "thunderbird", "starship", "rpmconf", "tailscale", "mesa-vulkan-drivers", "zsh"},
}
FOREIGN = {"laptop": {"paru", "zed"}, "desktop": {"tailscale"}}
DISTRO_SPECIFIC = {"paru": ["depends on the package manager (pacman)"],
                   "reflector": ["its description mentions Pacman"],
                   "rpmconf": ["depends on the package manager (python3-rpm)", "its description mentions rpmnew"]}
SERVICES = {"laptop": {"syncthing.service (user)": ("default", "user"), "bluetooth.service": ("bluetooth", "system")},
            "desktop": {"tailscaled.service": ("multi-user", "system"), "bluetooth.service": ("bluetooth", "system")}}

FLATHUB = "https://dl.flathub.org/repo/"
FEDORA_OCI = "oci+https://registry.fedoraproject.org"
# (remote, installation): (url, options)
FLATPAK_REMOTES = {
    "laptop": {("flathub", "system"): (FLATHUB, []), ("flathub", "user"): (FLATHUB, [])},
    "desktop": {("flathub", "system"): (FLATHUB, []), ("fedora", "system"): (FEDORA_OCI, ["oci"])},
}
# What each remote offers: {app id: display name}
FLATPAK_OFFERS = {
    FLATHUB: {"org.gimp.GIMP": "GNU Image Manipulation Program", "com.github.tchx84.Flatseal": "Flatseal",
              "md.obsidian.Obsidian": "Obsidian", "org.libreoffice.LibreOffice": "LibreOffice",
              "com.valvesoftware.Steam": "Steam"},
    FEDORA_OCI: {"org.fedoraproject.MediaWriter": "Fedora Media Writer"},
}
# app id: (remote, installation)
FLATPAKS = {
    "laptop": {"org.gimp.GIMP": ("flathub", "system"), "com.github.tchx84.Flatseal": ("flathub", "system"),
               "md.obsidian.Obsidian": ("flathub", "user")},
    "desktop": {"org.gimp.GIMP": ("flathub", "system"), "org.libreoffice.LibreOffice": ("flathub", "system"),
                "com.valvesoftware.Steam": ("flathub", "system"),
                "org.fedoraproject.MediaWriter": ("fedora", "system")},
}

HOME_FILES: dict[str, dict[str, str]] = {
    "laptop": {
        ".gitconfig": "[user]\n\tname = Demo User\n\temail = demo@example.invalid\n[init]\n\tdefaultBranch = main\n",
        ".zshrc": "# ~/.zshrc\nexport EDITOR=nvim\nalias ls='ls --color=auto'\nalias gs='git status'\n"
                  "bindkey -e\nsource /usr/share/zsh/plugins/zsh-autosuggestions/zsh-autosuggestions.zsh\n"
                  "eval \"$(fzf --zsh)\"\n",
        ".config/kitty/kitty.conf": "font_family JetBrains Mono\nfont_size 13.0\nbackground_opacity 0.92\n"
                                    "cursor_shape beam\nenable_audio_bell no\ntab_bar_style powerline\n",
        ".config/htop/htoprc": "htop_version=3.4.1\nfields=0 48 17 18 38 39 40 2 46 47 49 1\nsort_key=46\n"
                               "tree_view=1\nhide_kernel_threads=1\nshow_cpu_frequency=1\nhighlight_base_name=1\n",
        ".config/kdeglobals": "[General]\nColorScheme=BreezeDark\nfont=Inter,11,-1,5,400,0,0,0,0,0\n"
                             "fixed=JetBrains Mono,11,-1,5,400,0,0,0,0,0\nXftHintStyle=hintslight\n"
                             "[KDE]\nAnimationDurationFactor=0.5\nSingleClick=false\nLookAndFeelPackage=org.kde.breezedark.desktop\n"
                             "[KFileDialog Settings]\nRecent Files[$e]=file:///home/demo/notes.md\nSort by=Date\n",
        ".config/btop/btop.conf": "color_theme = \"Default\"\ntheme_background = False\nupdate_ms = 1500\n"
                                  "proc_sorting = \"cpu lazy\"\nproc_tree = True\n",
        ".config/nvim/init.lua": "vim.opt.number = true\nvim.opt.relativenumber = true\nvim.opt.expandtab = true\n"
                                 "vim.opt.shiftwidth = 2\nvim.g.mapleader = ' '\n",
        ".dotfiles/alacritty/.config/alacritty/alacritty.toml": "[font]\nsize = 12.5\n\n[window]\nopacity = 0.9\npadding = { x = 8, y = 8 }\n",
        ".local/share/flatpak/overrides/org.gimp.GIMP": "[Context]\nfilesystems=~/Pictures;xdg-download;\n",
        ".local/share/flatpak/overrides/global": "[Context]\nfilesystems=xdg-config/gtk-4.0:ro;\n",
    },
    "desktop": {
        ".gitconfig": "[user]\n\tname = Demo User\n\temail = demo@example.invalid\n[init]\n\tdefaultBranch = main\n",
        ".zshrc": "# ~/.zshrc\nexport EDITOR=nvim\nalias ls='ls --color=auto'\nbindkey -e\n"
                  "eval \"$(starship init zsh)\"\neval \"$(fzf --zsh)\"\n",
        ".config/kitty/kitty.conf": "font_family JetBrains Mono\nfont_size 11.0\nbackground_opacity 1.0\n"
                                    "cursor_shape beam\nenable_audio_bell no\n",
        ".config/htop/htoprc": "htop_version=3.4.1\nfields=0 48 17 18 38 39 40 2 46 47 49 1\nsort_key=46\n"
                               "tree_view=0\nhide_kernel_threads=1\nhighlight_base_name=1\n",
        ".config/kdeglobals": "[General]\nColorScheme=BreezeLight\nfont=Noto Sans,10,-1,5,400,0,0,0,0,0\n"
                             "XftHintStyle=hintfull\n[KDE]\nAnimationDurationFactor=1\nSingleClick=false\n"
                             "LookAndFeelPackage=org.kde.breeze.desktop\n"
                             "[KFileDialog Settings]\nRecent Files[$e]=file:///home/demo/todo.txt\nSort by=Name\n",
        ".config/btop/btop.conf": "color_theme = \"nord\"\ntheme_background = False\nupdate_ms = 2000\n"
                                  "proc_sorting = \"memory\"\nproc_tree = False\n",
        ".config/starship.toml": "add_newline = false\n\n[character]\nsuccess_symbol = \"[➜](bold green)\"\n",
        ".config/alacritty/alacritty.toml": "[font]\nsize = 11\n\n[window]\nopacity = 1.0\n",
        ".local/share/flatpak/overrides/org.gimp.GIMP": "[Context]\nfilesystems=~/Pictures;\nshared=network;\n",
    },
}
# ~/.local/bin: scripts (text) are compared like settings; programs by name only.
LOCAL_BIN: dict[str, dict[str, bytes]] = {
    "laptop": {"backup-notes": b"#!/bin/sh\nrsync -a --delete ~/notes/ /mnt/backup/notes/\n",
               "jj": b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64},
    "desktop": {"backup-notes": b"#!/bin/sh\nset -e\nrsync -a ~/notes/ /mnt/backup/notes/\n",
                "restart-sunshine": b"#!/bin/sh\nsystemctl --user restart sunshine\n"},
}
LOCAL_BIN_LINKS = {"desktop": {"ollama": "../share/ollama/bin/ollama"}}
# GSettings values set with dconf: {directory: {key: GVariant text}}.
DCONF = {
    "laptop": {"/org/gnome/desktop/interface/": {"color-scheme": "'prefer-dark'", "cursor-size": "24",
                                                  "font-name": "'Inter 11'"},
               "/org/virt-manager/virt-manager/": {"xmleditor-enabled": "true", "manager-window-width": "1100"}},
    "desktop": {"/org/gnome/desktop/interface/": {"color-scheme": "'default'", "cursor-size": "24"},
                "/desktop/ibus/general/": {"preload-engines": "['xkb:us::eng']"}},
}
# The laptop's alacritty config is a Stow link into ~/.dotfiles.
STOW_LINKS = {"laptop": {".config/alacritty/alacritty.toml": "../../.dotfiles/alacritty/.config/alacritty/alacritty.toml"}}
# htop was agreed on the desktop's version; the laptop changed since (drift).
AGREED_FROM = {"home:~/.config/htop": "desktop"}


class DemoRunner(FixtureRunner):
    """Answers the read-only package-manager questions Sameish asks, from the catalog."""

    def __init__(self, family: str, remotes: dict[tuple[str, str], tuple[str, list[str]]] | None = None) -> None:
        super().__init__({}, tools={"flatpak", "dconf", "systemctl", "stow"} | ({"pacman"} if family == "arch" else {"dnf"}))
        self.family = family
        self.units: set[str] = set()
        self.remotes = remotes or {}
        self.dconf: dict[str, dict[str, str]] | None = None  # the world's live values, set by DemoMachine

    def run(self, argv):
        argv = tuple(argv)
        cat = CATALOG[self.family]
        if argv[:2] == ("pacman", "-Si"):
            text = "".join(f"Repository      : extra\nName            : {n}\nDescription     : {d}\nURL             : {u}\n\n"
                           for n, (d, u, _, _) in cat.items() if n not in ("paru", "zed"))
            return CommandResult(argv, 0, text, "")
        if argv[:2] == ("pacman", "-F"):
            lines = [f"{p} is owned by extra/{n} 1.0-1" for p in argv[3:] for n, (_, _, bins, _) in cat.items()
                     if p.rsplit("/", 1)[-1] in bins and n not in ("paru", "zed")]
            return CommandResult(argv, 0 if lines else 1, "\n".join(lines) + "\n", "")
        if argv[:2] == ("dnf", "repoquery"):
            text = "".join(f"{n}\t{u}\t{d}\n" for n, (d, u, _, _) in cat.items() if n != "tailscale")
            return CommandResult(argv, 0, text, "")
        if argv[:1] == ("systemctl",):
            unit = argv[-3] if "--no-legend" in argv else ""
            return CommandResult(argv, 0, f"{unit} disabled disabled\n" if unit in self.units else "", "")
        if argv[:1] == ("stow",):
            return CommandResult(argv, 0, "", "")
        if argv[:2] == ("dconf", "dump") and self.dconf is not None:
            base = argv[2]
            text = ""
            for path, values in sorted(self.dconf.items()):
                if path.startswith(base) and values:
                    text += f"[{'/' if path == base else path[len(base):].rstrip('/')}]\n"
                    text += "".join(f"{k}={v}\n" for k, v in sorted(values.items())) + "\n"
            return CommandResult(argv, 0, text, "")
        if argv[:2] in (("dconf", "write"), ("dconf", "reset")) and self.dconf is not None:
            path, _, key = argv[2].rpartition("/")
            if argv[1] == "write":
                self.dconf.setdefault(path + "/", {})[key] = argv[3]
            else:
                self.dconf.get(path + "/", {}).pop(key, None)
            print(f"sameish demo: would run: {shlex.join(argv)}", file=sys.stderr)
            return CommandResult(argv, 0, "", "")
        if argv[:2] == ("flatpak", "remotes"):
            inst = argv[2].removeprefix("--")
            text = "".join(f"{n}\t{u}\t{','.join(o)}\n" for (n, i), (u, o) in self.remotes.items() if i == inst)
            return CommandResult(argv, 0, text, "")
        if argv[:2] == ("flatpak", "remote-ls"):
            remote = self.remotes.get((argv[-1], argv[2].removeprefix("--")))
            if remote is None:
                return CommandResult(argv, 1, "", f'error: Remote "{argv[-1]}" not found')
            return CommandResult(argv, 0, "".join(f"{a}\tstable\n" for a in FLATPAK_OFFERS.get(remote[0], {})), "")
        return CommandResult(argv, None, error="not simulated in the demo")


class DemoMachine(LocalMachine):
    """A demo machine: real files in a temporary home, simulated package manager."""

    def __init__(self, world: DemoWorld, name: str) -> None:
        family = "arch" if name == "laptop" else "fedora"
        runner = DemoRunner(family, FLATPAK_REMOTES[name])
        runner.units = {u.split(" ")[0] for u in SERVICES["desktop" if name == "laptop" else "laptop"]} | \
                       {u.split(" ")[0] for u in SERVICES[name]}
        super().__init__(home=world.base / name / "home", root=world.base / name / "root", runner=runner, label=name)
        self.world, self.name = world, name
        runner.dconf = world.dconf[name]

    def run_interactive(self, argv, privileged):
        print(f"sameish demo: on {self.name}, would run: {'sudo ' if privileged else ''}{shlex.join(argv)}",
              file=sys.stderr)
        self.world.simulate(self.name, list(argv))
        return 0


class DemoWorld:
    def __init__(self, base: Path) -> None:
        self.base = base
        self.packages = {k: set(v) for k, v in INITIAL.items()}
        self.services = {k: dict(v) for k, v in SERVICES.items()}
        self.flatpaks = {k: dict(v) for k, v in FLATPAKS.items()}
        self.dconf = {k: {p: dict(v) for p, v in dirs.items()} for k, dirs in DCONF.items()}
        for name, family in (("laptop", "arch"), ("desktop", "fedora")):
            root, home = base / name / "root", base / name / "home"
            (root / "etc").mkdir(parents=True, exist_ok=True)
            (root / "etc" / "os-release").write_text(
                'NAME="Arch Linux"\nID=arch\n' if family == "arch" else 'NAME="Fedora Linux"\nID=fedora\nVERSION_ID=43\n')
            (root / "etc" / "machine-id").write_text(hashlib.md5(f"demo-{name}".encode()).hexdigest() + "\n")
            for rel, text in HOME_FILES[name].items():
                (home / rel).parent.mkdir(parents=True, exist_ok=True)
                (home / rel).write_text(text)
            for prog, data in LOCAL_BIN[name].items():
                (home / ".local" / "bin").mkdir(parents=True, exist_ok=True)
                (home / ".local" / "bin" / prog).write_bytes(data)
                (home / ".local" / "bin" / prog).chmod(0o755)
            for prog, target in LOCAL_BIN_LINKS.get(name, {}).items():
                (home / ".local" / "bin" / prog).symlink_to(target)
            for rel, target in STOW_LINKS.get(name, {}).items():
                (home / rel).parent.mkdir(parents=True, exist_ok=True)
                (home / rel).symlink_to(target)
        self.machines = {"left": DemoMachine(self, "laptop"), "right": DemoMachine(self, "desktop")}

    def simulate(self, name: str, argv: list[str]) -> None:
        names = argv[argv.index("--") + 1:] if "--" in argv else []
        if argv[:2] in (["pacman", "-S"], ["dnf", "install"]):
            self.packages[name] |= set(names)
        elif argv[:2] in (["pacman", "-Rs"], ["dnf", "remove"]):
            self.packages[name] -= set(names)
        elif argv[:2] == ["flatpak", "install"] and len(names) == 2:
            self.flatpaks[name][names[1].split("//")[0]] = (names[0], argv[2].removeprefix("--"))
        elif argv[:2] == ["flatpak", "uninstall"] and names:
            self.flatpaks[name].pop(names[0].split("//")[0], None)
        elif argv[:1] == ["systemctl"] and names:
            unit = names[0] + (" (user)" if "--user" in argv else "")
            if "enable" in argv:
                self.services[name][unit] = ("default", "user" if "--user" in argv else "system")
            elif "disable" in argv:
                self.services[name].pop(unit, None)

    def inventory(self, spec: str) -> dict[str, Any]:
        name = "laptop" if spec in ("laptop", "left") else "desktop"
        family = "arch" if name == "laptop" else "fedora"
        m = self.machines["left" if name == "laptop" else "right"]
        inv = inspect(FixtureRunner({}, tools=set()), root=m.root, machine="x86_64", home=m.home).to_dict()
        inv["warnings"] = []
        inv["host"]["hostname"] = name
        inv["coverage"] = [c for c in inv["coverage"] if c["area"] not in ("flatpak", "dconf")]
        inv["coverage"] += [{"area": "flatpak", "counts": {}, "notes": []}, {"area": "dconf", "counts": {}, "notes": []},
                            {"area": "packages", "counts": {}, "notes": []},
                            {"area": "etc-scan", "counts": {}, "notes": []}]
        cat = CATALOG[family]
        for pkg in sorted(self.packages[name]):
            desc, url, _bins, _apps = cat.get(pkg, ("", "", [], []))
            attrs = {"version": "1.0-1", "url": url, "description": desc, "name": pkg,
                     "foreign": pkg in FOREIGN[name]}
            if pkg in DISTRO_SPECIFIC:
                attrs["distro_specific"] = DISTRO_SPECIFIC[pkg]
            if pkg in FOREIGN[name] and family == "fedora":
                attrs["repository"] = "tailscale-stable"
            inv["resources"].append({"kind": "package", "id": pkg, "provider": "pacman" if family == "arch" else "rpm",
                                     "scope": "system", "classification": "selected", "status": "explicit",
                                     "evidence": ["demo"], "attrs": attrs})
        inv["package_index"] = {n: {"url": cat.get(n, ("", "", [], []))[1], "bins": cat.get(n, ("", "", [], []))[2],
                                    "apps": cat.get(n, ("", "", [], []))[3]} for n in self.packages[name]}
        for unit, (wanted, scope) in self.services[name].items():
            base = unit.split(" ")[0]
            inv["resources"].append({"kind": "service-link", "id": f"/etc/systemd/{scope}/{wanted}.target.wants/{base}",
                                     "provider": "fs", "scope": "system", "classification": "candidate",
                                     "status": "unowned", "evidence": [],
                                     "attrs": {"unit": base, "wanted_by": f"{wanted}.target", "unit_scope": scope}})
        from .providers.dconf import value_fp
        for path, values in sorted(self.dconf[name].items()):
            if values:
                inv["resources"].append({"kind": "dconf-dir", "id": path, "provider": "dconf", "scope": "user",
                                         "classification": "candidate", "status": "set", "evidence": ["demo"],
                                         "attrs": {"keys": {k: value_fp(v) for k, v in sorted(values.items())}}})
        for (rname, inst), (url, opts) in FLATPAK_REMOTES[name].items():
            inv["resources"].append({"kind": "flatpak-remote", "id": rname, "provider": "flatpak", "scope": inst,
                                     "classification": "candidate", "status": "configured", "evidence": [],
                                     "attrs": {"installation": inst, "url": url, "options": opts}})
        for app, (rname, inst) in sorted(self.flatpaks[name].items()):
            url = FLATPAK_REMOTES[name][(rname, inst)][0]
            inv["resources"].append({"kind": "flatpak-app", "id": app, "provider": "flatpak", "scope": inst,
                                     "classification": "candidate", "status": "installed", "evidence": ["demo"],
                                     "attrs": {"installation": inst, "origin": rname, "origin_url": url,
                                               "branch": "stable", "arch": "x86_64", "version": "1.0",
                                               "name": FLATPAK_OFFERS[url].get(app, "")}})
        return inv


def setup(base: Path) -> DemoWorld:
    """Create the demo world and point Sameish's state at it (never the user's real state)."""
    os.environ["XDG_STATE_HOME"] = str(base / "state")
    world = DemoWorld(base)
    _seed_agreement(world)
    return world


def _seed_agreement(world: DemoWorld) -> None:
    """Pretend the machines once agreed on the desktop's htoprc, so the laptop's change shows as drift."""
    from .compare import compare
    from .session import DecisionStore, build_items

    left, right = world.inventory("laptop"), world.inventory("desktop")
    cmp = compare(left, right)
    store = DecisionStore.for_peers(cmp.left, cmp.right)
    for item in build_items(cmp):
        source = AGREED_FROM.get(item.key)
        if source:
            side = item.left if source == "laptop" else item.right
            store.data.setdefault("agreed", {})[item.key] = {"value": side["fp"], "at": "2026-10-01T09:00:00+00:00"}
    store.save()
