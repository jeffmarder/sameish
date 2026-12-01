"""A self-contained demo: two made-up machines ("laptop" on Arch, "desktop" on Fedora) in a
temporary directory, for trying the UI and for screenshots. `ui --demo new` adds a third: the laptop
freshly reinstalled on a new SSD ("fresh"), compared with a snapshot of the old laptop. Nothing here touches the real
system or the user's state: homes and roots are temporary directories, package managers are
simulated, and the decision state lives in the same temporary directory."""

from __future__ import annotations

import hashlib
import os
import shlex
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .inspection import inspect
from .machine import LocalMachine
from .runner import CommandResult, FixtureRunner

# Software both machines have under the same name: most of a real pair of machines looks like this.
SHARED: dict[str, tuple[str, str, list[str], list[str]]] = {
    'curl': ('command line tool for transferring data with URL syntax', 'https://curl.se/', ['curl'], []),
    'wget': ('Network utility to retrieve files from the web', 'https://www.gnu.org/software/wget/', ['wget'], []),
    'jq': ('Command-line JSON processor', 'https://jqlang.github.io/jq/', ['jq'], []),
    'rsync': ('A fast and versatile file copying tool', 'https://rsync.samba.org/', ['rsync'], []),
    'unzip': ('For extracting and viewing files in .zip archives', 'https://infozip.sourceforge.net/', ['unzip'], []),
    'tree': ('A directory listing program', 'https://oldmanprogrammer.net/source.php?dir=projects/tree', ['tree'], []),
    'lsof': ('Lists open files for running Unix processes', 'https://github.com/lsof-org/lsof', ['lsof'], []),
    'strace': ('A diagnostic, debugging and instructional userspace tracer', 'https://strace.io/', ['strace'], []),
    'wl-clipboard': ('Command-line copy/paste utilities for Wayland', 'https://github.com/bugaevc/wl-clipboard', ['wl-copy'], []),
    'ffmpeg': ('Complete solution to record, convert and stream audio and video', 'https://ffmpeg.org/', ['ffmpeg'], []),
    'mpv': ('a free, open source, and cross-platform media player', 'https://mpv.io/', ['mpv'], []),
    'keepassxc': ('Cross-platform community-driven port of KeePass', 'https://keepassxc.org/', ['keepassxc'], []),
    'inkscape': ('Professional vector graphics editor', 'https://inkscape.org/', ['inkscape'], []),
    'nmap': ('Utility for network discovery and security auditing', 'https://nmap.org/', ['nmap'], []),
    'pandoc': ('Conversion between markup formats', 'https://pandoc.org/', ['pandoc'], []),
    'hyperfine': ('A command-line benchmarking tool', 'https://github.com/sharkdp/hyperfine', ['hyperfine'], []),
    'git-delta': ('Syntax-highlighting pager for git and diff output', 'https://github.com/dandavison/delta', ['delta'], []),
    'zoxide': ('A smarter cd command', 'https://github.com/ajeetdsouza/zoxide', ['zoxide'], []),
    'yt-dlp': ('A youtube-dl fork with additional features and fixes', 'https://github.com/yt-dlp/yt-dlp', ['yt-dlp'], []),
    'restic': ('Fast, secure, efficient backup program', 'https://restic.net/', ['restic'], []),
    'aria2': ('Download utility that supports HTTP(S), FTP, BitTorrent', 'https://aria2.github.io/', ['aria2c'], []),
    'p7zip': ('Command-line file archiver with high compression ratio', 'https://github.com/p7zip-project/p7zip', ['7z'], []),
    'powertop': ('A tool to diagnose issues with power consumption', 'https://github.com/fenrus75/powertop', ['powertop'], []),
    'wireguard-tools': ('Tools for the WireGuard secure network tunnel', 'https://www.wireguard.com/', ['wg'], []),
}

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
        **SHARED,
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
        **SHARED,
    },
}

INITIAL = {
    "laptop": {"firefox", "git", "neovim", "fzf", "ripgrep", "fd", "bat", "htop", "btop", "kitty", "tmux",
               "syncthing", "obs-studio", "zed", "vulkan-radeon", "noto-fonts-cjk", "paru", "reflector", "zsh", *SHARED},
    "desktop": {"firefox", "git", "neovim", "fzf", "ripgrep", "bat", "htop", "btop", "kitty",
                "thunderbird", "starship", "rpmconf", "tailscale", "mesa-vulkan-drivers", "zsh", *SHARED},
}
# The fresh install: what the installer put there (not chosen by you, so not compared on its own).
INITIAL["fresh"] = {"firefox", "git", "zsh", "mesa", "curl", "wget", "unzip", "rsync", "lsof", "strace", "wl-clipboard"}
BASELINE = {"fresh": set(INITIAL["fresh"])}
FAMILY = {"laptop": "arch", "desktop": "fedora", "fresh": "arch"}
HOSTNAME = {"laptop": "laptop", "desktop": "desktop", "fresh": "laptop"}  # same laptop, new SSD
FOREIGN = {"laptop": {"paru", "zed"}, "desktop": {"tailscale"}, "fresh": set()}
DISTRO_SPECIFIC = {"paru": ["depends on the package manager (pacman)"],
                   "reflector": ["its description mentions Pacman"],
                   "rpmconf": ["depends on the package manager (python3-rpm)", "its description mentions rpmnew"]}
SERVICES = {"laptop": {"syncthing.service (user)": ("default", "user"), "bluetooth.service": ("bluetooth", "system")},
            "desktop": {"tailscaled.service": ("multi-user", "system"), "bluetooth.service": ("bluetooth", "system")},
            "fresh": {}}

FLATHUB = "https://dl.flathub.org/repo/"
FEDORA_OCI = "oci+https://registry.fedoraproject.org"
# (remote, installation): (url, options)
FLATPAK_REMOTES = {
    "laptop": {("flathub", "system"): (FLATHUB, []), ("flathub", "user"): (FLATHUB, [])},
    "desktop": {("flathub", "system"): (FLATHUB, []), ("fedora", "system"): (FEDORA_OCI, ["oci"])},
    "fresh": {("flathub", "system"): (FLATHUB, [])},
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
    "fresh": {},
}

# Settings that are already the same on both machines.
SAME_FILES = {
    ".config/mpv/mpv.conf": "profile=gpu-hq\nhwdec=auto-safe\nsave-position-on-quit=yes\n",
    ".config/git/ignore": ".direnv/\n*.swp\n.DS_Store\n",
    ".config/user-dirs.dirs": "XDG_DESKTOP_DIR=\"$HOME/Desktop\"\nXDG_DOWNLOAD_DIR=\"$HOME/Downloads\"\n",
    ".config/zathura/zathurarc": "set selection-clipboard clipboard\nset recolor true\n",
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
        **SAME_FILES,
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
        **SAME_FILES,
    },
}
HOME_FILES["fresh"] = {
    ".config/kdeglobals": "[General]\nColorScheme=BreezeLight\n[KDE]\nSingleClick=false\n"
                          "LookAndFeelPackage=org.kde.breeze.desktop\n",
    ".config/user-dirs.dirs": SAME_FILES[".config/user-dirs.dirs"],
}
# ~/.local/bin: scripts (text) are compared like settings; programs by name only.
LOCAL_BIN: dict[str, dict[str, bytes]] = {
    "laptop": {"backup-notes": b"#!/bin/sh\nrsync -a --delete ~/notes/ /mnt/backup/notes/\n",
               "jj": b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64},
    "desktop": {"backup-notes": b"#!/bin/sh\nset -e\nrsync -a ~/notes/ /mnt/backup/notes/\n",
                "restart-sunshine": b"#!/bin/sh\nsystemctl --user restart sunshine\n"},
    "fresh": {},
}
LOCAL_BIN_LINKS = {"desktop": {"ollama": "../share/ollama/bin/ollama"}}
# GSettings values set with dconf: {directory: {key: GVariant text}}.
DCONF = {
    "laptop": {"/org/gnome/desktop/interface/": {"color-scheme": "'prefer-dark'", "cursor-size": "24",
                                                  "font-name": "'Inter 11'"},
               "/org/virt-manager/virt-manager/": {"xmleditor-enabled": "true", "manager-window-width": "1100"}},
    "desktop": {"/org/gnome/desktop/interface/": {"color-scheme": "'default'", "cursor-size": "24"},
                "/desktop/ibus/general/": {"preload-engines": "['xkb:us::eng']"}},
    "fresh": {},
}
# The laptop's alacritty config is a Stow link into ~/.dotfiles.
STOW_LINKS = {"laptop": {".config/alacritty/alacritty.toml": "../../.dotfiles/alacritty/.config/alacritty/alacritty.toml"}}
# htop was agreed on the desktop's version; the laptop changed since (drift).
AGREED_FROM = {"home:~/.config/htop": "desktop"}
SYNCED_AT = "2026-10-01T09:00:00+00:00"

# The diary: what each machine's package manager logged (installer runs left out, as Sameish does),
# as (time, action, packages, command line).
HISTORY_BEGINS = {"laptop": "2026-09-14T16:02:00+00:00", "desktop": "2026-08-30T11:20:00+00:00",
                  "fresh": "2026-12-02T10:00:00+00:00"}
SNAPSHOT_AT = "2026-12-01T21:30:00+00:00"  # the old laptop, saved the evening before the SSD swap
HISTORY: dict[str, list[tuple[str, str, list[str], str]]] = {
    "laptop": [
        ("2026-09-14T17:10:00+00:00", "install", ["firefox", "git", "neovim", "fzf", "ripgrep", "zsh", "kitty"],
         "pacman -S firefox git neovim fzf ripgrep zsh kitty"),
        ("2026-09-14T17:25:00+00:00", "install", list(SHARED)[:12], "pacman -S " + " ".join(list(SHARED)[:12])),
        ("2026-09-15T08:31:00+00:00", "install", ["fd", "bat", "htop", "btop", "thunderbird"],
         "pacman -S fd bat htop btop thunderbird"),
        ("2026-09-15T09:02:00+00:00", "install", ["vulkan-radeon", "noto-fonts-cjk", "reflector"],
         "pacman -S vulkan-radeon noto-fonts-cjk reflector"),
        ("2026-09-15T09:40:00+00:00", "install", ["paru"],
         "pacman -U /home/demo/.cache/paru/clone/paru-bin/paru-bin-2.0.4-1-x86_64.pkg.tar.zst"),
        ("2026-09-21T11:00:00+00:00", "install", list(SHARED)[12:], "pacman -S " + " ".join(list(SHARED)[12:])),
        ("2026-10-12T20:15:00+00:00", "install", ["syncthing"], "pacman -S syncthing"),
        ("2026-10-30T18:05:00+00:00", "install", ["zed"],
         "pacman -U /home/demo/.cache/paru/clone/zed/zed-0.160.7-1-x86_64.pkg.tar.zst"),
        ("2026-11-02T21:48:00+00:00", "remove", ["thunderbird"], "pacman -Rs thunderbird"),
        ("2026-11-18T19:42:00+00:00", "install", ["obs-studio"], "pacman -S obs-studio"),
        ("2026-11-27T10:12:00+00:00", "install", ["tmux"], "pacman -S tmux"),
    ],
    "desktop": [
        ("2026-09-02T14:00:00+00:00", "install", ["neovim", "fzf", "ripgrep", "bat", "htop", "kitty", "zsh",
                                                  "thunderbird"],
         "dnf install neovim fzf ripgrep bat htop kitty zsh thunderbird"),
        ("2026-09-02T14:30:00+00:00", "install", list(SHARED), "dnf install " + " ".join(list(SHARED))),
        ("2026-09-10T19:30:00+00:00", "install", ["mesa-vulkan-drivers", "rpmconf"],
         "dnf install mesa-vulkan-drivers rpmconf"),
        ("2026-10-01T09:00:00+00:00", "install", ["btop"], "dnf install -- btop"),
        ("2026-10-15T22:10:00+00:00", "install", ["tailscale"], "dnf install tailscale"),
        ("2026-11-08T13:25:00+00:00", "remove", ["libreoffice-writer", "libreoffice-calc"],
         "dnf remove libreoffice-writer libreoffice-calc"),
        ("2026-11-12T20:40:00+00:00", "install", ["starship"], "dnf install starship"),
    ],
}
# When each demo file last changed (home-relative), and when each service was enabled.
MTIMES = {
    "laptop": {".config/mpv/mpv.conf": "2026-09-22T20:00:00", ".config/git/ignore": "2026-09-14T17:31:00",
               ".config/user-dirs.dirs": "2026-09-14T16:40:00", ".config/zathura/zathurarc": "2026-10-03T09:30:00",
               ".gitconfig": "2026-09-14T17:30:00", ".zshrc": "2026-11-26T22:05:00",
               ".config/kitty/kitty.conf": "2026-11-24T21:10:00", ".config/htop/htoprc": "2026-11-20T08:55:00",
               ".config/kdeglobals": "2026-11-10T18:20:00", ".config/btop/btop.conf": "2026-09-15T08:40:00",
               ".config/nvim/init.lua": "2026-11-25T16:45:00", ".config/alacritty/alacritty.toml": "2026-10-05T12:00:00",
               ".local/share/flatpak/overrides/org.gimp.GIMP": "2026-10-20T15:00:00",
               ".local/share/flatpak/overrides/global": "2026-09-16T10:00:00",
               ".local/bin/backup-notes": "2026-10-20T21:30:00", ".local/bin/jj": "2026-11-15T11:00:00"},
    "desktop": {".config/mpv/mpv.conf": "2026-10-01T09:00:00", ".config/git/ignore": "2026-09-02T14:21:00",
                ".config/user-dirs.dirs": "2026-08-30T12:00:00", ".config/zathura/zathurarc": "2026-10-01T09:00:00",
                ".gitconfig": "2026-09-02T14:20:00", ".zshrc": "2026-11-12T20:55:00",
                ".config/kitty/kitty.conf": "2026-09-03T10:00:00", ".config/htop/htoprc": "2026-10-01T09:00:00",
                ".config/kdeglobals": "2026-09-03T10:05:00", ".config/btop/btop.conf": "2026-10-02T19:00:00",
                ".config/starship.toml": "2026-11-12T20:50:00", ".config/alacritty/alacritty.toml": "2026-09-15T18:00:00",
                ".local/share/flatpak/overrides/org.gimp.GIMP": "2026-11-20T17:30:00",
                ".local/bin/backup-notes": "2026-10-25T09:15:00", ".local/bin/restart-sunshine": "2026-11-22T23:10:00",
                ".local/bin/ollama": "2026-11-28T19:00:00"},
}
HISTORY["fresh"] = []  # only the installer so far
MTIMES["fresh"] = {".config/kdeglobals": "2026-12-02T10:40:00", ".config/user-dirs.dirs": "2026-12-02T10:35:00"}
SERVICE_DATES = {"fresh": {}, **{"laptop": {"syncthing.service (user)": "2026-10-12T20:18:00+00:00",
                            "bluetooth.service": "2026-09-14T17:12:00+00:00"},
                 "desktop": {"tailscaled.service": "2026-10-15T22:12:00+00:00",
                             "bluetooth.service": "2026-09-02T14:05:00+00:00"}}}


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
        runner = DemoRunner(FAMILY[name], FLATPAK_REMOTES[name])
        runner.units = {u.split(" ")[0] for units in SERVICES.values() for u in units}
        super().__init__(home=world.base / name / "home", root=world.base / name / "root", runner=runner, label=name)
        self.world, self.name = world, name
        runner.dconf = world.dconf[name]

    def run_interactive(self, argv, privileged):
        print(f"sameish demo: on {self.name}, would run: {'sudo ' if privileged else ''}{shlex.join(argv)}",
              file=sys.stderr)
        self.world.simulate(self.name, list(argv))
        return 0


class DemoWorld:
    def __init__(self, base: Path, names: tuple[str, ...] = ("laptop", "desktop")) -> None:
        self.base = base
        self.packages = {k: set(v) for k, v in INITIAL.items()}
        self.services = {k: dict(v) for k, v in SERVICES.items()}
        self.flatpaks = {k: dict(v) for k, v in FLATPAKS.items()}
        self.dconf = {k: {p: dict(v) for p, v in dirs.items()} for k, dirs in DCONF.items()}
        for name in names:
            family = FAMILY[name]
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
            dirs: dict[Path, float] = {}
            for rel, when in MTIMES[name].items():
                t = datetime.fromisoformat(when).replace(tzinfo=UTC).timestamp()
                if (home / rel).is_symlink() or (home / rel).exists():
                    os.utime(home / rel, (t, t), follow_symlinks=False)
                    for parent in (home / rel).parents:
                        if parent == home:
                            break
                        dirs[parent] = max(dirs.get(parent, 0), t)
            for d, t in sorted(dirs.items(), key=lambda e: -len(e[0].parts)):
                os.utime(d, (t, t))
        self.events: dict[str, list[dict[str, Any]]] = {
            name: [{"at": at, "action": action, "names": names, "others": 0, "command": cmd}
                   for at, action, names, cmd in HISTORY[name]] for name in HISTORY}
        self.by_name = {name: DemoMachine(self, name) for name in names}
        self.machines = {"left": self.by_name["laptop"], "right": self.by_name["desktop"]}

    def simulate(self, name: str, argv: list[str]) -> None:
        names = argv[argv.index("--") + 1:] if "--" in argv else []
        if argv[:2] in (["pacman", "-S"], ["dnf", "install"]):
            self._logged(name, "install", sorted(set(names) - self.packages[name]), argv)
            self.packages[name] |= set(names)
        elif argv[:2] in (["pacman", "-Rs"], ["dnf", "remove"]):
            self._logged(name, "remove", sorted(set(names) & self.packages[name]), argv)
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

    def _logged(self, name: str, action: str, names: list[str], argv: list[str]) -> None:
        """What the machine's package manager would log, so the diary shows the demo's own changes."""
        if names:
            self.events[name].append({"at": datetime.now(UTC).isoformat(timespec="seconds"), "action": action,
                                      "names": names, "others": 0, "command": shlex.join(argv)})

    def inventory(self, spec: str) -> dict[str, Any]:
        name = {"left": "laptop", "right": "desktop"}.get(spec, spec)
        family = FAMILY[name]
        m = self.by_name[name]
        inv = inspect(FixtureRunner({}, tools=set()), root=m.root, machine="x86_64", home=m.home).to_dict()
        inv["warnings"] = []
        inv["host"]["hostname"] = HOSTNAME[name]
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
            baseline = pkg in BASELINE.get(name, ())
            inv["resources"].append({"kind": "package", "id": pkg, "provider": "pacman" if family == "arch" else "rpm",
                                     "scope": "system", "classification": "baseline" if baseline else "selected",
                                     "status": "explicit",
                                     "evidence": ["installed by the installer" if baseline else "demo"], "attrs": attrs})
        inv["history"] = {"begins": HISTORY_BEGINS[name], "events": list(self.events[name])}
        inv["package_index"] = {n: {"url": cat.get(n, ("", "", [], []))[1], "bins": cat.get(n, ("", "", [], []))[2],
                                    "apps": cat.get(n, ("", "", [], []))[3]} for n in self.packages[name]}
        for unit, (wanted, scope) in self.services[name].items():
            base = unit.split(" ")[0]
            inv["resources"].append({"kind": "service-link", "id": f"/etc/systemd/{scope}/{wanted}.target.wants/{base}",
                                     "provider": "fs", "scope": "system", "classification": "candidate",
                                     "status": "unowned", "evidence": [],
                                     "attrs": {"unit": base, "wanted_by": f"{wanted}.target", "unit_scope": scope,
                                               "modified": SERVICE_DATES[name].get(
                                                   unit, datetime.now(UTC).isoformat(timespec="seconds"))}})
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


def setup_new(base: Path) -> tuple[DemoWorld, Path]:
    """The "new SSD" demo: the laptop was saved to a snapshot the evening before, then reinstalled
    from scratch. Returns the world (with the fresh machine) and the snapshot file."""
    from . import snapshot

    os.environ["XDG_STATE_HOME"] = str(base / "state")
    world = DemoWorld(base, ("laptop", "desktop", "fresh"))
    snap = snapshot.capture(world.inventory("laptop"), world.by_name["laptop"])
    snap["created"] = SNAPSHOT_AT
    path = base / "laptop-2026-12-01.sameish"
    snapshot.write(path, snap)
    return world, path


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
            store.data.setdefault("agreed", {})[item.key] = {"value": side["fp"], "at": SYNCED_AT}
    store.data["syncs"] = [{"at": SYNCED_AT, "ops": [
        {"machine": cmp.left["machine_key"], "summary": "update ~/.config/htop/htoprc", "item": "home:~/.config/htop",
         "ok": True},
        {"machine": cmp.right["machine_key"], "summary": "install btop", "item": "package:btop", "ok": True}]}]
    store.save()
