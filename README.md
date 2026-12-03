# Sameish

**All the benefits of being organized, without having to be organized.**

You've installed packages, tweaked application settings, edited files in `/etc`, and customized your desktop. Now you want to set up another machine the same way — or bring two existing machines back into sync. Good luck remembering everything you've changed.

Sameish does the remembering for you.

```bash
sameish ui my-desktop
```

Compare your Linux machines over SSH, even if they're running different distributions.

- Discover packages installed on one machine but not the other.
- Automatically identify equivalent packages across distributions.
- Compare application configurations and cherry-pick individual settings.
- Synchronize changes in either direction.
- Keep intentional differences and stop being asked about them.

Neither machine is the source of truth. You decide what to share and what to keep local.

No central server. No background daemon. No mandatory Git repository. No configuration management homework.

## Retrospective configuration management

Sameish is for people who **don't want to manage their machines deliberately**.
Frankly, it's for the laziest Linux users imaginable.
Changing your terminal font size shouldn't require a change management process.

Traditional configuration management asks you to declare your intentions before
making changes and maintain those declarations as your needs evolve. Sameish
takes the opposite approach: **retrospective configuration management**.

- **Traditional:** Declare → Apply → Use → Maintain
- **Retrospective:** Use → Discover → Review → Reconcile

Install software, tweak preferences, experiment, and forget what you changed.
When the drift starts to bug you, Sameish discovers the differences and lets you
get them back under control in one sitting. Drift isn't necessarily a mistake.
It might be an improvement you haven't propagated yet, or a difference you
actually want to preserve.

**It isn't for everyone.** If you want exact, reproducible, declared state on
every machine, you'll be happier with tools built for that discipline:
[chezmoi](https://www.chezmoi.io/), Ansible, or [Nix](https://nixos.org/)/Home Manager.

Or you can keep your machines same-ish.


![The Linux Configuration Tool Quadrant: Sameish alone in the "It Probably Shouldn't Work, But It Does" quadrant](docs/quadrant.png)

## What it looks like

![Sameish showing how same-ish a laptop and a desktop are](docs/screenshots/overview.png)

**What happened, without having kept notes.** Sameish reads what each machine already
remembers: the package manager's history back to installation (Arch and Fedora; not yet
Gentoo), and when each setting last changed. You get a diary of both machines side by side, and every entry says where it
stands now. Nothing had to be installed or running beforehand.

![A two-lane diary of what was installed, removed and changed on each machine](docs/screenshots/diary.png)

**Drift since you last synced.** Sameish remembers what both machines last agreed on, so it
can tell you *which* machine changed something and suggest carrying the change over.

![A setting changed on the laptop since the last sync, with a suggested direction](docs/screenshots/drift.png)

**Down to the key.** For INI-style (KDE), TOML, JSON and `key=value` files you see only the
keys that differ, with window sizes, recent files and timestamps folded away. Click a value
to choose that machine's version of just that key. Other files get a side-by-side diff.

![Key-by-key differences in kdeglobals](docs/screenshots/keys.png)

**Packages across distributions.** For anything installed on only one machine, Sameish
looks in the other machine's own repositories. It tries the same name, a packaging variant,
the same program, the same upstream project, and finally a related name with a
near-identical description. It also tells you plainly when something can't be
reconciled: it's specific to one distribution (paru, reflector, rpmconf) or the other
distribution doesn't package it. When metadata can't tell (`vulkan-radeon` vs
`mesa-vulkan-drivers`), you confirm the counterpart once and Sameish remembers it.
Flatpak apps are simpler: an app ID is the same everywhere, so Sameish only checks that the
other machine has a remote with the same URL that offers it. And Steam is Steam whether it's
a distribution package on one machine and a Flatpak on the other: that's shown as the same
program, installed differently, not as two differences.

![fd on Arch is installable as fd-find on Fedora](docs/screenshots/package.png)

**Plan, then apply.** Every change is checked against the machine it will run on before you
confirm. Package managers keep their own confirmation and sudo prompts. On Gentoo, emerge is
asked first, without changing anything, so a masked package or one it would keep shows up in
the plan with emerge's reason instead of halfway through.

![The plan: what would change on each machine](docs/screenshots/plan.png)

It has a dark mode too.

![Dark mode](docs/screenshots/keys-dark.png)

## Try it

You need Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```sh
uv tool install git+https://github.com/jeffmarder/sameish
sameish ui --demo                 # two made-up machines; changes nothing real
sameish ui --demo new             # a freshly reinstalled laptop and a snapshot of the old one
```

The demo builds a laptop and a desktop in a temporary directory. Everything works there,
including apply, which only writes inside that directory and simulates package installs.

Or, from a clone: `uv run sameish ui --demo`.

## Use it

```sh
sameish inspect                   # what makes this machine yours (read-only)
sameish ui my-desktop             # review this machine vs another, in your browser
```

`my-desktop` is anything `ssh` understands: an alias from `~/.ssh/config`, or
`user@host`. **Nothing needs to be installed on the other machine** except `python3`
(3.12+). Sameish streams itself over SSH for each run and leaves nothing behind.

The UI opens in your browser, in the spirit of `fish_config`. Decide item by item (keyboard: `j`/`k`, `1`/`2`, `d`, `i`, `s`), or in bulk.
When you're ready, **Plan & apply**. File and setting changes are applied from the page. A plan
that installs or removes packages (anything that needs `sudo` or asks questions) gives you the
`sameish apply …` command to run in another terminal, so its prompts get a terminal of their own.

Everything is also available from the terminal:

```sh
sameish compare my-desktop        # the same review, as text
sameish decide use laptop htop    # make htop's settings like the laptop's
sameish decide different paru     # intentionally different
sameish plan my-desktop           # preview (read-only)
sameish apply my-desktop          # carry it out (asks first)
sameish same arch:vulkan-radeon fedora:mesa-vulkan-drivers   # confirm a counterpart
```

### Reinstalling, or replacing a machine

```sh
sameish snapshot --sudo           # save this machine to one private file (--sudo: root-only /etc too)
# ...reinstall, swap the SSD, or unbox the new one...
sameish ui laptop-2026-12-01.sameish   # pick what to bring back
```

The snapshot is broad: every setting Sameish finds, the `/etc` files you changed, GSettings
values, and your package lists. Bringing things back is selective, item by item, like any other
review, and the snapshot itself is never changed. Secrets never go in it. `sameish unpack FILE`
lists what's inside and prints any single file, for the things you'd rather restore by hand.

## What it looks at

| Area | What | How |
|---|---|---|
| Packages | what *you* chose, not dependencies or what the installer picked | install reasons plus `pacman.log` / dnf history; Gentoo's world file |
| System config | `/etc` files changed from the package defaults, and files packages don't own | package checksums (`pacman`, `rpm -V`, Portage's package database) |
| Flatpak | installed apps and the remote each came from; your permission overrides | `flatpak list`; installs only from a remote with the same URL; overrides key by key |
| Services | systemd units you enabled (not OpenRC) | links in `/etc/systemd` |
| Home | dotfiles and `~/.config` | content fingerprints; drill-down on demand |
| Your programs | scripts and programs in `~/.local/bin` | scripts compared like settings; programs by name |
| GSettings | values set in dconf (GNOME, GTK and other apps) | `dconf dump`, key by key; changed with `dconf write` |
| Stow | settings managed by GNU Stow | compared by their source file; writes go to the source; stop using Stow per package when you like |

What makes this machine *yours* is told apart from what came with it, using each
distribution's own metadata. Installer choices (archinstall, Anaconda, image builds) and
files written by package hooks are recognised and set aside. A small set of built-in rules
covers the rest: package-manager tooling, generated files, and where secrets live.

## Safety

- **Read-only until you apply.** `inspect`, `compare`, `ui` and `plan` change nothing.
- **Secrets stay put.** Keys, credentials, shell history, browser and Electron profiles
  are never read or copied. In the UI, anything that looks like a password or token is
  redacted before it's shown. When you apply a copy of a setting, that file travels
  as-is over your own SSH connection.
- **Every write is checked first.** A file that changed since the plan is not
  overwritten. The previous version is backed up under
  `~/.local/state/sameish/backups/`. Writes are atomic and never go through symlinks.
- **Removals are opt-in.** Removing packages, files or services needs an explicit flag.
- **Connectivity is protected.** Units that could cut you off (sshd, NetworkManager,
  firewalls, VPNs) are never changed automatically.
- **Plain SSH.** Your normal OpenSSH config, keys and host verification. No agent, X11
  or port forwarding, no account, no telemetry. Everything a peer
  sends back is treated as untrusted and validated.
- **A private UI.** The browser page is served to your machine only. It's opened with a
  one-time code that's never put in a URL or a process argument, and runs on an
  HttpOnly, SameSite cookie with CSRF protection and a strict Content-Security-Policy.
- **Only reconcile machines you trust.** Config files and shell rc files can run code.
  Copying a setting from another machine means trusting that machine, just as copying
  the file by hand would.

Sameish keeps its own state (decisions, the last agreed state, confirmed equivalences,
backups) in `~/.local/state/sameish/`.

## Status and limits

Sameish is young and opinionated. It's built for one person's real workflow (Arch, Fedora
and Gentoo machines) and is now shared in case it's useful to you.

- **Distributions:** Arch Linux, conventional Fedora (not rpm-ostree/Silverblue) and Gentoo
  (packages are installed, removed and marked there through emerge).
  Home settings are compared on any distribution.
- **Two machines at a time.** Three machines work as pairs.
- **Settings:** the top level of `~/.config` and your dotfiles. App defaults can't be
  known in general, so on a single machine most settings are "present"; comparing two
  machines is where differences become meaningful.
- **`/etc` files** are inventoried and saved in snapshots, but not yet compared or changed
  between machines (services are). That includes Gentoo's Portage settings (USE flags,
  keywords, masks); Sameish only writes its own testing-branch keywords file.
- **Not yet covered:** software installed by other tools (Homebrew, `cargo`, `pipx`,
  `uv tool`, `mise`), Flatpak app data and system-wide overrides, the rest of `~/.local`.

## More detail

[How Sameish works](docs/how-it-works.md) covers the details: what each command
inspects, how packages are matched, drift and agreements, Stow handling, and exactly
what apply does.

## Development

```sh
uv run pytest
```

The core is standard-library Python. That's what lets Sameish run on the other machine
without installing anything there.

## License

[MIT](LICENSE)
