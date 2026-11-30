# sameish

**Keep your Linux machines the same-ish, without the discipline.**

> Can't be bothered to put your dotfiles in a git repo? Neither can we.
> Use your machines however you like, and make them the same-ish later.

You have a laptop and a desktop (or three machines). You install things, tweak settings
and enable services wherever you happen to be working. Over weeks they drift apart. That's
fine, and it's normal. Then one day you want them back in line, so you open Sameish and:

- **see** how the machines drifted: packages, config files, settings, services;
- **drill into** any difference, down to the individual key in a KDE config file;
- **cherry-pick** what should be the same and which machine has the version you want;
- **leave alone** what should stay different;
- **apply** it, with a preview first and backups of anything it overwrites.

Then you go back to using your machines normally.

![Sameish showing what drifted between a laptop and a desktop](docs/screenshots/overview.png)

## Who it's for, and who it isn't

Sameish is for people who **don't want to manage their machines deliberately**. Frankly,
it's for the laziest Linux users imaginable, and we say that with love. You don't have to
commit every change to a dotfiles repo, run everything through `chezmoi`, or rebuild from
a Nix flake. You just use your computers, and when the drift starts to bug
you, you get it back under control in one sitting.

Dotfile managers also stop at dotfiles. Sameish looks at what you actually installed and
enabled too. It works **across distributions**, so an Arch laptop and a Fedora desktop can
be reconciled, and it knows that `fd` on one is `fd-find` on the other.

**It isn't for everyone.** If you want exact, reproducible, declared state on every
machine, you'll be happier with tools built for that discipline: a git repo with GNU Stow,
[chezmoi](https://www.chezmoi.io/), Ansible, or [Nix](https://nixos.org/)/Home Manager.
Sameish is deliberately *same-ish*. It doesn't promise identical machines, and it never
treats either machine as the authority.

## What it looks like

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

![fd on Arch is installable as fd-find on Fedora](docs/screenshots/package.png)

**Plan, then apply.** Every change is checked against the machine it will run on before you
confirm. Package managers keep their own confirmation and sudo prompts.

![The plan: what would change on each machine](docs/screenshots/plan.png)

It has a dark mode too.

![Dark mode](docs/screenshots/keys-dark.png)

## Try it

You need Python 3.12+ and [uv](https://docs.astral.sh/uv/).

From a clone of this repository:

```sh
uv run sameish ui --demo          # two made-up machines; changes nothing real
```

The demo builds a laptop and a desktop in a temporary directory. Everything works there,
including apply, which only writes inside that directory and simulates package installs.

To install the `sameish` command for real use, from the same clone:

```sh
uv tool install .
```

## Use it

```sh
sameish inspect                   # what makes this machine yours (read-only)
sameish ui my-desktop             # review this machine vs another, in your browser
```

`my-desktop` is anything `ssh` understands: an alias from `~/.ssh/config`, or
`user@host`. **Nothing needs to be installed on the other machine** except `python3`
(3.12+). Sameish streams itself over SSH for each run and leaves nothing behind.

The UI opens in your browser, served only to your own machine, in the spirit of
`fish_config`. Decide item by item (keyboard: `j`/`k`, `1`/`2`, `d`, `i`, `s`), or in bulk.
When you're ready, **Plan & apply**. Prompts from `sudo` and the package managers appear
in the terminal running `sameish ui`.

Everything is also available from the terminal:

```sh
sameish compare my-desktop        # the same review, as text
sameish decide use laptop htop    # make htop's settings like the laptop's
sameish decide different paru     # intentionally different
sameish plan my-desktop           # preview (read-only)
sameish apply my-desktop          # carry it out (asks first)
sameish same arch:vulkan-radeon fedora:mesa-vulkan-drivers   # confirm a counterpart
```

## What it looks at

| Area | What | How |
|---|---|---|
| Packages | what *you* chose, not dependencies or what the installer picked | install reasons plus `pacman.log` / dnf history |
| System config | `/etc` files changed from the package defaults, and files packages don't own | package checksums (`pacman`, `rpm -V`) |
| Services | units you enabled | links in `/etc/systemd` |
| Home | dotfiles and `~/.config` | content fingerprints; drill-down on demand |
| Stow | settings managed by GNU Stow | compared by their source file; writes go to the source |

What makes this machine *yours* is told apart from what came with it, using each
distribution's own metadata. Installer choices (archinstall, Anaconda, image builds) and
files written by package hooks are recognised and set aside. There's no mapping database
between distributions; matching uses each side's metadata. A small set of built-in rules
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
  or port forwarding, no daemon, no server, no account, no telemetry. Everything a peer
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

Sameish is young and opinionated. It's built for one person's real workflow (an Arch
laptop and a Fedora desktop) and is now shared in case it's useful to you.

- **Distributions:** Arch Linux and conventional Fedora (not rpm-ostree/Silverblue).
  Home settings are compared on any distribution.
- **Two machines at a time.** Three machines work as pairs.
- **Settings:** the top level of `~/.config` and your dotfiles. App defaults can't be
  known in general, so on a single machine most settings are "present"; comparing two
  machines is where differences become meaningful.
- **Not yet covered:** Flatpak, software installed outside the package manager
  (`~/.local/bin`, `cargo`, `uv tool`, `mise`), GSettings/dconf values, `~/.local`.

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
