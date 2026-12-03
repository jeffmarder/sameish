# How Sameish works

Reference details behind the [README](../README.md): what each command looks at, how
differences are classified, and what apply does.

## Usage

```sh
sameish inspect          # human summary; hides machine-specific, generated, sensitive items
sameish inspect --all    # include hidden categories
sameish inspect --json   # versioned inventory (schema sameish.inventory/4)
sameish inspect --no-home  # skip home directory discovery
sameish ui HOST          # review in your browser (local web UI, like fish_config)
sameish snapshot [FILE]  # save this machine to one private file (default HOSTNAME-DATE.sameish)
sameish snapshot --sudo  # ...including the /etc files only root can read (secrets still stay out)
sameish ui FILE.sameish  # review this machine against a snapshot (the snapshot is read-only)
sameish unpack FILE [PATH]       # list a snapshot, or print one file from it
sameish compare HOST     # this machine vs an SSH host (nothing installed there)
sameish compare A.json B.json   # two saved inventories; 'local' means this machine
sameish decide use HOST ITEM...  # plan: make ITEM the same, HOST has the wanted version
sameish decide different ITEM... # intentional difference (resurfaces if either side changes)
sameish decide ignore ITEM...    # never show again;  `decide clear ITEM...` undoes
sameish decisions                # decisions for the machines in the last comparison
sameish plan HOST                # preview what your decisions would change (read-only)
sameish apply HOST               # carry them out (asks first; --allow-removals for removals)
uv run pytest                   # fixture tests (no live system access)
```

## What `compare` does

Compares two inventories (this machine, a saved `inspect --json`, or an SSH host).
For an SSH host, the stdlib-only package is zipped in memory, streamed over `ssh`
stdin into a temp directory, run with the remote `python3` (>= 3.12), and deleted.
Your normal OpenSSH config applies; agent forwarding is off.

- **Home settings**: compared by content fingerprint per file. Matching settings
  are counted, not listed; app defaults cancel out when both machines run the same
  app. Settings that exist on only one machine are listed. Values are never shown.
- **Stow packages** linked on one machine only, and **services** enabled on one only.
- **Packages**: each package chosen on one machine is matched against *everything*
  installed on the other (so a dependency counts as present), using the same name,
  shared desktop app ids, shared executables and upstream URLs. There is no mapping
  database. A match where the package's own program is missing is reported as a
  "possible" match, not a full one. Packages that aren't installed on the other
  machine at all are looked up in the other machine's repositories (see below).
  Between Gentoo and another distribution, "the same name" sets the category aside
  (`helix` = `app-editors/helix`). It is only a possible match in Gentoo's library
  categories (`dev-python/black` is Arch's `python-black`) or when several categories
  have the name; system user and group packages (`acct-user/dnsmasq`) never match. A
  package chosen on both (`media-gfx/gimp` in Gentoo's world file, `gimp` chosen on Arch)
  is the same choice when the names match one to one without the category; two chosen
  Gentoo packages with the same name in different categories stay a difference.
- **`/etc` files** are inventoried (and saved in snapshots) but not compared between
  machines yet; services enabled in `/etc/systemd` are.
- **The same program, installed differently**: Steam is Steam whether it's a distribution
  package or a Flatpak. A package on one machine and a Flatpak or a `~/.local/bin` program
  on the other become one item, "Same program, installed differently", which counts as
  same-ish and plans nothing. Evidence: the package ships the Flatpak's desktop app ID, the
  package provides the program's command, or the names are the same apart from case,
  spaces and packaging suffixes (`Steam` = `steam`, `Mission Center` = `mission-center`).
  A partly shared name (`Heroic` / `heroic-games-launcher-bin`) is only a hint on the two
  separate items. A program one machine has more than one way (a package and a Flatpak, or
  a package and a `~/.local/bin` program) is listed as "Installed more than one way": worth
  knowing, never changed, and not counted as a difference between the machines. Homebrew,
  cargo, pipx and similar aren't inventoried yet.

## What `inspect` does

On Arch it runs only `pacman -Qii`, `pacman -Qqm` and `pacman -Ql` and reads
`/var/log/pacman.log`. On Fedora (conventional, not rpm-ostree) it runs only `rpm -qa`
queries, `rpm -Va --configfiles` and `dnf history list/info --json`, and reads dnf5's
`packages.toml`. On Gentoo it runs nothing: it reads Portage's installed-package database
(`/var/db/pkg`) and your world set (`/var/lib/portage/world`, plus the user sets named in
`world_sets`). All commands run with `LC_ALL=C`. It also reads `/etc` metadata. It never reads file contents, follows symlinks, crosses
filesystem/btrfs subvolume boundaries, or enters `.snapshots`/`.git`/Timeshift
directories.

- **Packages you chose**: explicit packages you named on a pacman command line on the
  live system, plus foreign packages (not in any sync repo; may be AUR, local builds, or
  packages dropped from repos). Packages the installer chose are collapsed; `--all`
  lists them grouped by installer step, so archinstall "additional packages" stay
  visible as their own group.
- **Fedora equivalents**: install reasons from dnf5 (`User`, `External User`); packages
  from third-party repositories (from dnf history) play the role of foreign packages;
  config changes from `rpm -V`, keeping content changes, permission-only changes,
  unreadable files and truly missing files apart.
- **Gentoo equivalents**: the world set is exactly the packages you asked for, so there is
  no guessing from history; everything else (including the profile's `@system` set) counts
  as a dependency. Packages are named `category/name` (`app-editors/helix`); a package
  installed in several slots is one item. Packages from an overlay (`guru`, `local`) play
  the role of foreign packages. Every package file under `/etc` is checked against the
  checksum Portage recorded when installing it (Portage records the shipped file's checksum
  even when it wrote the new version as `._cfg0000_NAME`), and `._cfg0000_NAME` files are
  listed as updates waiting for `etc-update` or `dispatch-conf`.
- **Provenance from package history**: on Arch, installer runs are recognised by
  targeting another root (`-r /mnt`). On Fedora, leading image-build or installer
  transactions in dnf history play that role, and only install-type commands count
  as requests (`dnf upgrade` also marks new kernels as "User"). Anaconda's log times
  mark when installation finished. File modification times are matched to pacman command windows:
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
- **Your programs in `~/.local/bin`** (runs on any distro): direct entries only.
  - **Scripts** (text files starting with `#!`, up to 1 MB) are compared and copied
    like settings: content diff, redaction, a backup before writing, and the
    executable bit kept (never setuid). A script linked from a Stow package is
    compared by its source.
  - **Programs** (binaries, and links such as a self-updating install's
    `~/.local/bin/x -> ~/.local/share/x/versions/…`) are compared by name only, so a
    newer version isn't a difference. Sameish can't tell how a program was installed,
    so it never copies or removes one; the plan says so.
- **GSettings values** (with home discovery): `dconf dump /`, one item per dconf
  directory (usually one app's or one schema's settings). The inventory carries a
  fingerprint per key, never the values; values are read when you look closer or
  apply. The binary database (`~/.config/dconf/user`) is never read or written
  directly.
- **Flatpak permission overrides** (`flatpak override --user`, kept in
  `~/.local/share/flatpak/overrides/`): one item per app (and `global`). Each is a
  keyfile, compared and copied key by key like any INI setting. System-wide overrides
  (`/var/lib/flatpak/overrides`) need root to change and are not inspected; neither is
  a user directory moved with `FLATPAK_USER_DIR`.
- **Flatpak apps** (runs on any distro): `flatpak list --app` and `flatpak remotes`
  for the user and system installations. Runtimes are left out, like package
  dependencies. Each app records its remote, that remote's URL, its branch and
  whether it's installed for your user or system-wide. Apps in other (custom)
  installations are reported in the coverage notes and not compared. The output
  parsed is flatpak's plain, tab-separated form, which it prints whenever its output
  isn't a terminal (checked against flatpak 1.18's source).
- **Hidden** (shown with `--all`, always in JSON): machine identity and hardware
  layout, generated state, secrets. See `src/sameish/rules.py` and `homescan.HOME_RULES`.
  This machine's home rules also apply to the file lists inside folders that come from the
  other machine or a snapshot, so a file excluded here (an app's session state, a key) is
  never offered, even from a snapshot made before the rule existed.

## Flatpak apps

A Flatpak app has the same app ID on every distribution, so there's no name matching
to do: the same ID on both machines counts as the same app, same-ish, whichever
remote, branch or installation each one uses. An app on one machine only becomes an
item ("Install on desktop" or "Remove on laptop"). A version update doesn't reopen a
decision you made.

Remote names are local labels, so the source is matched by URL. When you plan an
install, the destination machine looks for a remote with the same URL as the one the
app came from. It tries the same installation (user or system) first, then the other
one, and checks that the remote offers the app on its architecture (`flatpak
remote-ls --cached`, which re-downloads only if the cache can't be used). If no remote
matches, or one with the same name points somewhere else, the install is blocked with
the reason. Sameish never adds a remote: a peer's URL is never turned into a new
software source on your machine.

## Can a package be reconciled?

For every package chosen on one machine and missing on the other, `compare` and
the UI say which of these it is. It uses only each distribution's own metadata:

- **Specific to its distribution.** It depends on the package manager (pacman/libalpm,
  rpm/dnf), or its description names it or the distro (AUR, Pacman, RPM Fusion,
  COPR…). Examples: paru, reflector, rpmconf, rpmfusion-*-release. A package that
  only *ships* a pacman/dnf hook (e.g. needrestart) still counts as reconcilable if
  the other side has it. Keeping these different is the natural choice.
- **Installable**, or **installable under another name**: found in the other
  machine's repositories by
  - name;
  - name with packaging suffixes and prefixes ignored (`-bin`, `-git`, `-devel`,
    `python-`/`python3-`, `_` vs `-`);
  - providing the same program (Arch: `pacman -F`);
  - the same upstream project URL;
  - a related name with a near-identical description (`fd` -> `fd-find`,
    `sof-firmware` -> `alsa-sof-firmware`).
- **Maybe available**: weaker or ambiguous evidence (e.g. several candidates).
- **Not in the other machine's repositories**: can't be reconciled from there
  (AUR, COPR or vendor packages, or software the other distro doesn't package).

Lookups are cache-only. On Fedora they read the system's dnf cache
(`/var/cache/libdnf5`) read-only, then the user's. `--refresh-metadata` lets dnf
download metadata instead. On Gentoo they run nothing: they read the ebuild repositories
listed in `repos.conf` (each one's `metadata/md5-cache`, or for a hand-made overlay without
one, its ebuild names and literal `DESCRIPTION`/`HOMEPAGE`/`KEYWORDS` lines), as of the last
sync. Language libraries map to Gentoo's categories (`python-requests`/`python3-requests` ↔
`dev-python/requests`, `perl-` ↔ `dev-perl/`, `ruby-`/`rubygem-` ↔ `dev-ruby/`), in both
directions. A Gentoo find also says what stands in the way of installing it: only in the
testing branch (`~amd64`, unless `ACCEPT_KEYWORDS` or `package.accept_keywords` accepts it),
not keyworded for the machine at all, or from an overlay (third-party). Package masks aren't
read here; the plan asks emerge (below). The UI's "Can't reconcile" filter lists the last two
groups, so they can be marked "keep different" in one go.

### When metadata can't tell: confirm it yourself

Some packages are the same software with nothing in common in their metadata
(`vulkan-radeon` ↔ `mesa-vulkan-drivers`, `postgresql-libs` ↔ `libpq`), and some matches
are ambiguous (`noto-fonts-cjk` → several Fedora font packages). Confirm them once:

- in the UI: the package's "Counterpart on …" card. Confirm a suggestion, or search the
  other machine's repositories and installed packages and pick one or more;
- or on the command line: `sameish same arch:vulkan-radeon fedora:mesa-vulkan-drivers`.
  `sameish equivalences` lists them; `--forget` removes one.

Confirmations live in `$XDG_STATE_HOME/sameish/equivalences.json`, per distribution rather
than per machine, so they apply to every pair of those distributions (Gentoo names include
the category: `sameish same arch:helix gentoo:app-editors/helix`). They override guessing in
compare, availability, plan and apply. They're a record of your decisions; nothing is
shipped or inferred.

## Stow-managed settings

A setting reached through a GNU Stow link is compared by its source's content, so it
lines up with a plain copy on the other machine. Links are followed only when their
target is a real path inside your home, with no further symlinks. The UI tags such
settings ("Stow on laptop") and names the package and source. Writes to a
Stow-managed side go to the source file in your dotfiles repo (reviewable with
`git diff`), never through the link. Deleting Stow-managed files is left to you.

### Stop using Stow

When you'd rather let Sameish keep a package's settings same-ish, stop using Stow for
it on a machine: from the Stow banner on a setting, the "Stow links" area, or
`sameish decide unstow HOST PACKAGE`. It's planned like any other change. When it's
applied, every link from that package becomes a real copy of the file or directory it
points to, so nothing about the setting changes. Your dotfiles repo is left as it is;
delete it when you're ready.

- The machine finds the package's links itself, the way Stow owns them: for each
  path in the package, the highest link that resolves to the same path in the
  package. That includes folded directory links and links deeper than the home scan
  looks. The plan lists them, and apply refuses if they changed since.
- A link is only replaced when its target is a real path inside the package (no
  further symlinks). Packages holding a secrets location (`~/.ssh`, credentials…)
  are refused: unstow those by hand.
- Each file is copied next to the link and moved over it, so the link itself is
  replaced, never its target. A directory link is replaced by a copy of the directory;
  if that fails, the link is put back.
- Afterwards, "linked" is no longer the agreed state for that package, so the other
  machine's links aren't flagged as drift with a suggestion to unlink them.

## Review sessions and decisions

`compare` turns differences into **items** with stable keys (`package:fd`,
`home:~/.config/htop`, `service:libvirtd.service`, `stow:helix`). The web UI works on
this item model; `compare --json` emits it.

Decisions are stored per pair of machines in `$XDG_STATE_HOME/sameish` (mode 0700/0600),
keyed by a hash of each machine's `/etc/machine-id`, so they follow the machines
regardless of hostname or which side runs the comparison. Each decision records a
fingerprint of both sides. When anything changes, the item comes back as
"changed since you decided". `use` decisions take effect when you run plan and apply.

## The review UI

`sameish ui HOST` compares this machine with HOST, then serves a local page on
127.0.0.1 on a random port and opens your browser through a private launch page with a
one-time code, exchanged for an HttpOnly session cookie. The Host header is checked, API
POSTs need a custom header and JSON, and the page has a strict, nonce-based
Content-Security-Policy. With `--no-browser` it prints a link that works once. Ctrl-C
stops it.

- **Overview** (the landing page, the logo, `o`, or `#overview`): the same-ish meter and
  the diary, described below. `#diary` scrolls straight to the diary.
- Sidebar: review state (to review, changed since decided, planned, kept different,
  ignored) and areas (packages, settings, services, Stow links).
- List: grouped by what kind of difference it is. Use the checkboxes and the bulk bar
  to decide many items at once.
- Detail:
  - Packages: both machines side by side, with the evidence for a match.
  - Settings: fetched on demand from both machines (secrets redacted, excluded
    paths refused, size-capped). Key/value files (KDE/INI, JSON, TOML, `key=value`)
    are compared key by key, with likely app-state keys collapsed. Click a value to
    choose that machine's value for that key. Other files get a side-by-side diff.
    In a folder, each differing file has its own buttons ("Use laptop's", "Copy to
    desktop", "Delete on desktop") to take just that file and leave the rest of the
    folder alone. A choice for the whole folder overrides them.
- **Plan & apply** (header button, or `#plan`): the same plan as `sameish plan`, checked
  against both machines, with sudo/removal badges, reasons and exact commands. "Include
  removals" is opt-in. A plan that runs commands (a package manager, sudo, `flatpak`,
  `systemctl`, `stow`: anything that may ask a question or print) isn't applied from the
  page. It shows the `sameish apply …` command to run in another terminal instead (same
  machines, same flags, and `XDG_STATE_HOME` when it isn't the default), so prompts and
  output don't mix with the terminal running the server; the server refuses to apply such
  a plan itself. That command rebuilds the plan from the same saved decisions, shows it and
  asks before changing anything; "I've run it: check again" then inspects both machines
  again. Without "Include removals" the command has no `--allow-removals`, and the page says
  how many removals it leaves out. A plan that only writes files, GSettings or Stow copies is applied from the page:
  it asks for confirmation, then runs one machine at a time with a live log, and both
  machines are inspected again afterwards. (The demo applies everything from the page.)
  Changing any decision invalidates the reviewed plan.
- The header's "Plan & apply (N)" counts planned items plus choices inside items (a file,
  a key) that would still change something; a file already copied earlier isn't counted.
- Buttons say what will happen ("Install on desktop", "Remove on laptop",
  "Use laptop's"). Decisions are plans; nothing is applied yet.
- Keys: `j`/`k` move, `x` select, `1`/`2` use left/right, `d` keep different,
  `i` ignore, `/` filter, `o` overview. `#item=KEY` deep-links to an item.

## The overview: how same-ish, and what happened

**The meter** counts what the comparison found, area by area: everything the same on
both machines, plus every review item, sorted into one of these:

- **the same**: identical on both;
- **the same software under another name**: a package matched across distributions, or
  installed on both but chosen on only one;
- **kept different on purpose**, **planned**, **ignored** (not counted at all);
- **can't be reconciled**: a package specific to one distribution, or not in the other
  machine's repositories;
- **still differs**: everything else.

The percentage is (same + same software) ÷ everything counted, rounded down, so 100% means
nothing differs. With planned changes it also says what applying them would bring it to.
Packages that came with the installer aren't counted, since they aren't compared.

**The diary** shows what happened on each machine, side by side by day. Nothing has to
be installed or running beforehand, because the history is already there:

- **Packages**: installs and removals from the package manager's own history
  (`pacman.log`, dnf history), back to the installation. Only what a command asked for is
  named: dependencies are counted, while upgrades, reinstalls and installer runs are left
  out. The most recent 400 events travel in the inventory. Gentoo's history isn't read
  yet: `emerge.log` is readable only by root and the `portage` group.
- **Settings, programs in `~/.local/bin`, `/etc` files**: their modification times. A
  file keeps no history, so each file shows only its **latest** change, labelled
  "last changed". Files written by the installer, generated files and secrets are left
  out.
- **Services**: when the enablement link was created.
- **Syncs**: every apply is remembered (the last 50 per pair of machines) and shown as
  a "Synced with Sameish" marker. "Since last sync" starts the diary there.
- **Not dated**: Flatpak apps and GSettings values, so they aren't in the diary.

Each entry says where it stands now ("not on desktop", "still on desktop", "✓ on both",
"removed since", "planned"…), and anything that still differs opens its review item.

## How machines drifted: the last agreed state

Every `compare` (and the UI) remembers, per pair of machines, what is the same on
both: each identical setting's fingerprint, packages chosen on both, services enabled
on both, and Stow packages linked on both. It's stored with the decisions and dated
from when it first agreed.

The next time they differ, each difference is explained against that record:

- **changed on X**: the other machine still has the agreed version;
- **removed on X**;
- **changed on both machines**: a conflict, look closer.

Items with no record stay neutral, because direction is unknown on first contact.
For one-sided changes, the UI suggests carrying the change over: the suggested button
is marked, there's a "Follow suggestions" bulk action, and `s` on the keyboard follows
it. Drifted items come first, under "Drifted since last sync". Removals are only ever
suggested, and still need `--allow-removals` at apply time.

## Snapshots: reinstalling or replacing a machine

`sameish snapshot` saves this machine to one gzip-compressed JSON file (`sameish.snapshot/1`),
created 0600 and never overwritten. It's broad on purpose, because it may be the last copy:

- the full inventory (packages, Flatpak apps and remotes, services, Stow links, package history);
- the contents of **every** home setting the inventory found, including machine-specific ones
  (monitor layout) and the Stow directory itself, read the way files are read for copying;
- the `/etc` files the inventory found you changed or added **in the places people configure**
  (`rules.ETC_CONFIGURED`): network and DNS, printers, snapper, the package manager, boot and
  kernel, systemd, hardware and drivers, locale, login and desktop, firewall and SSH server,
  mounts and shares, scheduled jobs, containers and VMs. Other `/etc` changes aren't read; they're
  listed by name (`sameish unpack`). Files with a password in a URL (a CUPS printer address, say)
  are skipped. This is as far as your user can read them.
  With `--sudo`, the ones only root can read are read too: through `sudo python -m sameish
  _read_etc`, which reads only the canonical `/etc` paths it's given, never follows symlinks,
  writes nothing, and checks every file against the secret rules (so `/etc/shadow`, SSH host keys,
  NetworkManager connections, WireGuard and iwd configs stay out even inside a captured directory);
- all GSettings values.

Never in it: secrets (keys, credentials, password stores, browser and app profiles, command
history, any file containing a private key), generated files and caches, app data. Saved network
connections (NetworkManager, iwd, WireGuard) stay out whole rather than with the passwords cut
out: telling secret lines from settings in every format is a promise Sameish can't keep reliably.
You add your Wi-Fi networks and VPNs again after restoring. The command
prints what it saved, what it couldn't capture and why, and what's never included.

Restoring is selective. Any command that takes a machine also takes a snapshot file:
`sameish ui laptop-2026-12-01.sameish` compares this machine with it, item by item. The snapshot
is labelled "HOSTNAME snapshot" (a reinstalled machine usually keeps its hostname) and is
read-only: buttons that would change it are disabled, and any operation planned for it is blocked
("a snapshot can't be changed"). Copying from it works like copying from a live machine: its files
are recreated in a private temporary directory, so the same reading, redaction and fingerprint
checks apply. Machine-specific files are kept but never offered for copying.

Sameish doesn't restore `/etc` by itself yet. `sameish unpack FILE` lists everything in a
snapshot, and `sameish unpack FILE PATH` prints one file (exact bytes when redirected, with
control characters escaped on a terminal), e.g. `sameish unpack laptop.sameish /etc/pacman.conf`.

A snapshot file is validated like data from another machine when it's read back: every entry must
belong to its inventory, paths must be canonical and stay inside home or `/etc`, modes can't carry
setuid bits, and each file's content must match its recorded fingerprint.

## Plan and apply

`plan` turns "use" decisions (and per-file and key-level choices from the UI) into operations
on a specific machine, and checks each one against that machine with read-only
probes. It asks:

- which package provides this in its repositories (`pacman -Si`/`-F`; `dnf -C
  repoquery`, or with `--refresh-metadata`, a dnf metadata download; on Gentoo, the
  ebuild repositories' metadata cache, read without running anything);
- where a Flatpak app would come from (see [Flatpak apps](#flatpak-apps));
- whether the unit exists;
- whether `stow --no` reports a conflict;
- which links a Stow package has, when you stop using Stow for it;
- whether `dconf write` can reach the session bus there;
- on Gentoo, whether emerge would install or remove the packages (`emerge --pretend`; see
  below).

Each operation is ready, blocked (with the reason), needs review, or not possible.

`apply` shows the same preview and asks you to type `yes`. Then, one machine at a
time:

- **Testing-branch packages (Gentoo):** a package found only in the testing branch gets its
  own plan step first: "accept media-gfx/krita from Gentoo's testing branch (~amd64)". Apply
  adds `media-gfx/krita ~amd64` to Sameish's own file,
  `/etc/portage/package.accept_keywords/sameish` (it never edits yours), through a fixed
  script run with sudo. The script checks its arguments again, refuses if the file changed
  since the plan read it, never writes through a link, and replaces the file atomically
  (Portage ignores the dot-named temporary file; checked in Portage's source). The previous
  copy is kept in Sameish's backups. If `package.accept_keywords` is a single file rather
  than a directory, the plan asks you to add the line yourself. Packages with no keyword for
  the machine at all (live ebuilds) still need review.
- **Asking emerge first (Gentoo):** while the plan is checked, Sameish runs
  `emerge --pretend --quiet --noreplace -- ATOMS` as your user on that machine (it changes
  nothing and needs no root). If the plan also accepts testing-branch packages, emerge is
  pointed (`--config-root`) at a private, temporary copy of `/etc/portage` with those entries
  added, so it answers as if they were already written; the copy leaves out `gnupg`, never
  writes through a link, and is deleted afterwards. A package emerge refuses (masked, no
  matching ebuild, a blocker, a USE change it needs) is blocked with emerge's reason, its
  testing-branch entry isn't written, and the other packages go ahead. When emerge's refusal
  doesn't name a package, each one is tried alone (up to 10). If emerge can't be asked, the
  installs aren't ready. Each check takes a few seconds.
- **Gentoo removals and marks** go through emerge, which edits the world file itself:
  removing is `emerge --ask --depclean -- category/name` (with package names, depclean
  removes only those, only if nothing installed needs them, and drops them from the world
  file; its dependencies stay), marking as a dependency is `emerge --ask --deselect`, and
  marking as chosen is `emerge --ask --noreplace` (both checked in Portage's source). emerge
  exits successfully even when it decides to keep a package, so the plan asks it first
  (`emerge --pretend --depclean --verbose -- ATOMS`, as your user, changing nothing): a
  package it would keep is blocked with what needs it ("emerge would keep gui-apps/sddm:
  needed by kde-plasma/plasma-meta"), and one it neither keeps nor lists for removal isn't
  ready either. Sameish still checks the package database and world file afterwards and
  reports what didn't happen as a failure. A package
  you chose through one of your sets (`@desktop`) needs review: those commands only edit the
  world file, so remove it from `/etc/portage/sets/…` yourself.
- **Packages:** installs are batched into one native command (`pacman -S --needed`
  / `dnf install` / `emerge --ask --noreplace`), run interactively so the package manager's own confirmation and
  sudo prompt appear. Remote commands run over `ssh -t`.
- **Flatpak apps:** `flatpak install --user|--system -- REMOTE APP//BRANCH`, one
  app at a time, interactively, so flatpak's own confirmation appears. It brings the
  runtime the app needs. System-wide installs run with sudo; user installs never do.
- **Files:** each file is re-checked right before writing. If either side changed
  since the plan, it stops. The old file is backed up under
  `$XDG_STATE_HOME/sameish/backups/<time>/`, and the new one is written atomically
  with the source's mode. Symlinks and symlinked parents (Stow) are never written
  through. Excluded paths (secrets, state) are refused on both machines.
- **GSettings:** both machines' values are read again first; if anything changed
  since you decided, nothing is written. Then each key is set with `dconf write PATH
  VALUE` (or `dconf reset PATH`), one argv list per key, run on the machine itself, so a
  value never passes through a shell. A value that was redacted when you chose it is
  refused key by key. Resetting values only the other machine lacks is a removal. Writes
  need the session bus there (checked when planning).
- **Single files in a folder:** only the chosen file is written (or deleted, which is
  a removal); the rest of the folder is left as it is. Both folders must have been
  fingerprinted completely. A file that changed on either machine since you chose it
  needs choosing again.
- **Key-level edits:** only the chosen keys change in INI/key=value files; everything
  else is left as it is. A key whose values changed since you decided, or that holds
  a secret, is refused.
- **Services:** units that affect network or remote access (sshd, NetworkManager,
  firewalls, VPNs…) are never changed automatically.
- **Removals:** removing packages, Flatpak apps, files, services or Stow links, and resetting
  GSettings values, happens only with
  `--allow-removals`.
- **Failures:** it stops at the first failure and reports what was done.

## Known limitations

- Arch, conventional Fedora and Gentoo only. Other distributions (and rpm-ostree systems) get
  home discovery only.
- Gentoo: only the package you chose is accepted from the testing branch: if it needs other
  testing-only packages, the plan's emerge check blocks it with emerge's list. Marks aren't
  checked with emerge beforehand (they're checked afterwards). Removing a package leaves its
  dependencies installed (a later `emerge --depclean` of your own removes them). A package
  you chose through one of your sets is left to you. There's
  no package history (`/var/log/emerge.log` is usually readable by the `portage` group only).
  OpenRC services aren't inspected. Portage settings (`make.conf`, `package.use`,
  `package.accept_keywords`, masks) aren't compared between machines yet.
- Runs unprivileged: root-only files are reported as unknown.
- Owned `/etc` files outside package backup lists are not checked (`pacman -Qkk` is not run).
- Provenance needs an intact `/var/log/pacman.log` that begins with the installation;
  a custom `LogFile` in pacman.conf is not followed yet.
- File provenance uses modification times: an edit made while pacman was running, or a
  daemon rewriting its own state, can be misattributed.
- Original package file contents are not recovered.
- Home: there are no per-app baselines, so on a single machine most `~/.config` content
  is unclassified. `~/.local` (apart from `~/.local/bin`) and Flatpak app data
  (`~/.var/app`) are not inspected.
- GSettings: some dconf directories hold app state rather than preferences (file
  chooser history, per-VM folders); they show up like any other difference, so
  ignore or keep them different. System-wide dconf defaults and locks are not read.
- `/etc` files aren't compared or changed between machines yet (only listed by `inspect`
  and saved in snapshots); `sameish unpack` prints a snapshot's copy to restore by hand.
- Not yet inspected: systemd runtime state/presets/masks, hardware/environment facts,
  software installed by other tools (Homebrew, cargo, pipx, npm, uv tool, mise),
  system-wide Flatpak overrides.
- Account and group changes (`/etc/passwd`, `/etc/group`) are hidden as machine-specific
  until there is a proper model for them.
