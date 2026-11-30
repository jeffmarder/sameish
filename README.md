# Sameish

Discover what makes a Linux machine yours, and keep several machines same-ish.
See [DESIGN.md](DESIGN.md) for the full design.

Status: Phase 0, read-only Arch discovery. Nothing here writes to the system.

## Usage

```sh
uv run sameish inspect          # human summary; hides machine-specific, generated, sensitive items
uv run sameish inspect --all    # include hidden categories
uv run sameish inspect --json   # versioned inventory (schema sameish.inventory/0)
uv run sameish inspect --no-home  # skip home directory discovery
uv run sameish compare HOST     # this machine vs an SSH host (nothing installed there)
uv run sameish compare A.json B.json   # two saved inventories; 'local' means this machine
uv run pytest                   # fixture tests (no live system access)
```

## What `compare` does today

Compares two inventories (this machine, a saved `inspect --json`, or an SSH host).
For an SSH host, the stdlib-only package is zipped in memory, streamed over `ssh`
stdin into a temp directory, run with the remote `python3` (>= 3.12), and deleted.
Your normal OpenSSH config applies; agent forwarding is off.

- **Home settings**: compared by content fingerprint per file. Matching settings
  are counted, not listed; app defaults cancel out when both machines run the same
  app. Settings that exist on only one machine are listed. Values are never shown.
- **Stow packages** linked on one machine only, and **services** enabled on one only.
- **Packages** only within the same distribution for now (Arch/Fedora matching is next).

## What `inspect` does today

Runs only `pacman -Qii`, `pacman -Qqm` and `pacman -Qlq` (with `LC_ALL=C`), reads
`/var/log/pacman.log`, and reads `/etc` metadata. It never reads file contents, follows symlinks, crosses
filesystem/btrfs subvolume boundaries, or enters `.snapshots`/`.git`/Timeshift
directories.

- **Packages you chose**: explicit packages you named on a pacman command line on the
  live system, plus foreign packages (not in any sync repo; may be AUR, local builds, or
  packages dropped from repos). Packages the installer chose are collapsed; `--all`
  lists them grouped by installer step, so archinstall "additional packages" stay
  visible as their own group.
- **Provenance from pacman.log**: installer runs are recognised by targeting another
  root (`-r /mnt`). File modification times are matched to pacman command windows:
  files last written during installation or by package hooks/scriptlets are hidden.
- **Config changed from package defaults**: package backup files whose checksum
  differs from the package database.
- **Config added outside packages**: unowned files, directories (reported once
  with a file count) and symlinks under `/etc`.
- **Needs review**: `.pacnew`/`.pacsave` files and missing package config files.
- **Services enabled**: unowned unit links in `/etc/systemd/{system,user}`, one per unit.
- **Couldn't check**: unreadable without privileges. Unknown, not unmodified.
  Summarised by package unless `--all`.
- **Home config** (runs on any distro): top-level dotfiles and the first level of
  `~/.config` only.
  - Symlinks into a Stow-style folder (`~/.dotfiles/<pkg>/...`) are reported as
    managed by you, with the packages linked and not linked on this machine.
  - A live file that also exists in an unlinked Stow package is flagged for review
    (identical or different).
  - Dotfiles are compared with their `/etc/skel` originals by digest.
  - Browser/Electron profiles, keys, credentials, history, caches and toolchains
    are excluded without being read.
  - Everything else is **unclassified**: present, but without a baseline to tell
    your changes from app defaults. It is never labelled a customization.
- **Hidden** (shown with `--all`, always in JSON): machine identity and hardware
  layout, generated state, secrets. See `src/sameish/rules.py`.

## Known limitations

- Arch only. Other distributions report "unsupported" and inventory nothing.
- Runs unprivileged: root-only files are reported as unknown.
- Owned `/etc` files outside package backup lists are not checked (`pacman -Qkk` is not run).
- Provenance needs an intact `/var/log/pacman.log` that begins with the installation;
  a custom `LogFile` in pacman.conf is not followed yet.
- File provenance uses modification times: an edit made while pacman was running, or a
  daemon rewriting its own state, can be misattributed.
- Original package file contents are not recovered (Phase 1).
- Home: no per-app baselines yet (Phase 1), so most `~/.config` content is
  unclassified. `~/.local`, Flatpak data and GSettings/dconf values are not inspected.
- Not yet inspected: systemd runtime state/presets/masks, hardware/environment facts,
  software installed outside pacman (`~/.local/bin`, cargo, npm, uv tool, mise).
- Account and group changes (`/etc/passwd`, `/etc/group`) are hidden as machine-specific
  until there is a proper model for them.
