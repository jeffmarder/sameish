# Sameish: notes for coding agents

Sameish compares Linux machines (Arch, conventional Fedora and Gentoo today) and lets the user
reconcile packages, Flatpak apps, services, home settings, GSettings and GNU Stow links
(`/etc` files are inventoried and snapshotted, not yet compared). It
compares machine to machine, and nothing is ever declared up front. The user just uses
their machines, then makes them **same-ish** when they feel like it. Read
[README.md](README.md) for the pitch and [docs/how-it-works.md](docs/how-it-works.md)
for the details. [docs/design-notes.md](docs/design-notes.md) is the original brief,
kept for history and partly outdated.

**Starting a session?** Read `docs/sprints/handoff.md` first if it exists. It's the
maintainer's private, gitignored briefing on where things stand and what's next.
Decisions waiting on the maintainer are briefed in `docs/sprints/decisions-pending.md`
when there are any.

## Commands

```sh
uv run pytest -q                  # the gate: all tests must pass
uv run ruff check src tests       # lint (config in pyproject.toml)
uv run sameish ui --demo          # the whole UI against two made-up machines
uv run sameish inspect            # this machine, read-only
```

CI (`.github/workflows/ci.yml`) runs ruff and the tests on Python 3.12 and 3.13.

## Layout

- `src/sameish/`: the core. **Standard library only** (Python ≥ 3.12). That's what lets
  the package be zipped and streamed over SSH to run on a peer without installing
  anything (`transport.py`). Don't add runtime dependencies.
- **Inspection:**
  - `providers/` holds `pacman.py`, `rpm.py` and `portage.py` (Gentoo: reads the installed-package
    database and the world set, runs nothing), `pacmanlog.py` and `dnfhistory.py` (provenance:
    installer vs user), plus `flatpak.py` and `dconf.py` (any distribution);
  - `etcscan.py`, `homescan.py` and `rules.py` handle discovery and the built-in rules;
  - `snapshot.py` saves a machine to one file and serves it back as a read-only machine;
    `stowexit.py` replaces a Stow package's links with copies.
- **Comparison and decisions:**
  - `compare.py` matches two inventories (`validate()` guards peer data);
  - `sameprogram.py` spots one program installed through different package managers
    (a package here, a Flatpak or `~/.local/bin` program there);
  - `session.py` builds the items and stores decisions and the last agreed state;
  - `availability.py`, `repo.py` and `equivalence.py` do cross-distro package matching
    (`portagerepo.py` reads a Gentoo machine's ebuild repositories offline, and asks
    `emerge --pretend` about planned installs and removals);
  - `overview.py` builds the same-ish meter and the diary (package history, file times, syncs).
- **Changes:** `plan.py` checks operations against each machine; `apply.py` carries
  them out; `machine.py` holds the per-machine reads, guarded writes and probes,
  locally or via the `_machine` SSH helper.
- **UI:** `web/` is the local web UI (stdlib `http.server`, plain JS, no build step).
- **Demo:** `demo.py` builds the two made-up machines for `ui --demo` and screenshots.

## Rules that matter

- **Peer data is untrusted.** Anything that comes back from another machine passes
  through `compare.validate()` or equivalent checks. Home ids must be canonical
  (`content.canonical_home_id`), and names passed to commands must match
  `machine.SAFE_NAME`. Commands are argv lists, never a shell, except the fixed,
  `shlex`-quoted remote command strings.
- **Secrets are never read or copied.** Exclusions live in `homescan.HOME_RULES`, and
  anything shown in the UI is redacted (`content.redact`). Files containing a private
  key are never copied.
- **Writes go through `machine.write_files`.** It checks a precondition fingerprint,
  takes a backup, replaces atomically, and never writes through symlinks. Stow-managed
  files are written at their source.
- **Removals are opt-in, and connectivity and login units are never changed**
  (`plan.PROTECTED_UNITS`, `DANGEROUS_UNITS`).
- **Security regressions** have tests in `tests/test_security.py`. Add one when you
  close a hole.
- **Screenshots and docs use the demo machines only.** Never use a real machine's
  hostnames, package lists or config contents.
- **Test against fixtures, not the developer's machines.** Live runs against real
  machines need the user's OK. Point `XDG_STATE_HOME` at a scratch directory so
  experiments don't touch real decisions.

## How we work (principles that were earned)

- **Verify claims about code you don't control.** Before asserting how pacman, dnf, rpm,
  ssh, Stow, systemd or a browser behaves (especially in a comment or doc that later work
  relies on), read its source or run it. Mark unverified claims as unverified. When you
  can't verify, design so the claim doesn't have to hold: a guarantee built into the
  design (the bad state can't be represented) beats a behavioural assumption.
- **Fixtures test the code; reality tests claims.** Check a claim about real behaviour
  against the demo or a real machine (with the maintainer's OK) before making it.
- **A test that didn't run is not a test that passed.** When reporting gates, name which
  ones actually ran and which were skipped (e.g. a shell that isn't installed). A skip
  must be visible; never report "all green" over tests that didn't execute.
- **Never present a guess as a fact.** If the evidence is weak, say "possible" or
  "unclassified"; if only the user knows, ask or show an honest "unknown" state.
- **Fail closed, fail loud.** An ambiguous check blocks (an operation that couldn't be
  verified is never "ready"); missing coverage is reported, never silently dropped.
- **Secure by default.** Every new way in (a command, an endpoint, a file Sameish writes,
  data from a peer) ships with its protections and a regression test written from the
  attacker's side.
- **Change both ends of a wire together.** The local CLI and the peer helper (`_machine`,
  `content`), the inventory and session schemas, and their docs change in the same
  commit. Bump a schema version (`sameish.inventory/3`, …) when its format changes.
- **Scope your completion claims.** "Done" means every item raised, including review
  findings, not every item you were tracking. Say which is which.
- **Leave other processes alone.** Never stop a process you didn't start, and never
  `pkill -f` a pattern that appears in your own command line (it matches your shell).
- **Beautiful, intuitive, highly functional:** in that order of visibility and the
  reverse order of priority. Eye candy must tell the truth.

## Style

Plain, honest wording in the UI and docs. Say what will happen ("Install fd-find on
desktop", "Remove on laptop"), never hide a removal behind "use", and never claim
certainty the evidence doesn't support (that's why "unclassified" and "possible
match" exist). Keep the vibe: same-ish, not exact.
