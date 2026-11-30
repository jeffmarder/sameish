> **Design notes, kept for history.** This is the original design brief Sameish was built
> from, including the instructions given to the AI coding agent that helped build it. Parts
> describe plans that changed or never happened (a `sync` command, profile export, Gentoo).
> For what Sameish actually does, see [How Sameish works](how-it-works.md).

# Sameish

## Technical design and prototype brief

**Status:** Proposed design; no implementation or live-system validation yet.

**Purpose:** Discover what makes a Linux machine uniquely yours, and keep several machines similar without making them identical.

## 1. Problem and philosophy

Linux systems accumulate intentional customizations through ordinary use: installing packages, editing `/etc`, changing application preferences, enabling services and adapting to hardware. Months later it is difficult to identify what makes a machine unique, reproduce it, or selectively bring another machine into agreement.

Declarative systems solve some of this but require users to express changes through a separate configuration model. Dotfile managers require knowing what to track. File synchronization cannot distinguish preferences from generated defaults, hardware settings or runtime state. Traditional configuration management tends to assume an authoritative controller.

Sameish starts with the live system. Users continue using native package managers and editing native files. The tool discovers differences, explains them, and lets users selectively reconcile them. Drift is normal and expected: the user should never have to register, track or declare a change before making it.

### Primary use cases

1.  **What makes this machine mine?** People use a machine for months and forget what they customized. Before a major upgrade, a hardware replacement or adding another machine, Sameish should quickly show what is distinctive about this machine, with honest confidence levels. This must be valuable with only one machine.
2.  **How have my machines drifted?** A user works on several machines, sometimes all daily, sometimes one alone for weeks. When they choose, Sameish opens a review session that shows how the machines diverged, lets them decide what to keep, discard or leave intentionally different, and applies the result. Later sessions focus on what changed since the last agreement.
3.  **Migrate or add a machine.** A new or freshly upgraded machine is a peer that starts nearly empty; bringing it up to date is the same review flow, sourced from another machine or an exported profile.

All three use the same engine: compare live state against a *reference* (distribution/application baseline, a peer, the last agreed state, or a profile), classify differences with evidence, record decisions, and apply only approved operations.

The initial real-world pair is an Arch laptop and a Fedora desktop; a third machine may be added later. Cross-distribution comparison is therefore on the critical path for peer sessions, not a later refinement.

### Design decisions

  --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  Decision                                 Rationale
  ---------------------------------------- ---------------------------------------------------------------------------------------------------------------------------------------
  Separate project from Emergence          Emergence is a Gentoo installer; Sameish is ongoing, distribution-independent system management. Future integration is optional.

  Arch first                               Existing lived-in Arch laptop is the first real test case; pacman metadata and package archives offer a practical discovery baseline.

  Fedora next, Gentoo later                Existing Fedora desktop provides a useful cross-distro test; Gentoo adds rich package policy without dictating the core model.

  Live inspection, not declaration-first   No requirement to register a change before making it.

  SSH on demand                            Avoid Syncthing setup, shared folders, registration, central services and custom network protocols.

  Symmetric peers                          Either machine can initiate comparison; neither is inherently authoritative.

  Selective convergence                    Individual packages, settings and diff hunks can move in either direction; intentional differences remain.

  Native metadata and defaults             Avoid maintained package mapping databases and distro-wide configuration abstractions.

  Minimal remembered state                 Remember decisions and last agreed values, not a timeline of changes.

  Optional portable exports                Useful for replacement machines and offline recovery without mandatory Git.

  Agreement state on every peer            Either machine may initiate a session after weeks apart; neither should be the sole keeper of history.

  Pairwise now, N-way ready                Two machines today; key agreement records so a third peer can join without contradictory pairwise state.

  Bounded discovery                        Never scan whole filesystems or cross filesystem/subvolume boundaries; snapshots and backups are not configuration.
  --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

## 2. Scope and non-goals

Sameish is not a package manager, installer, dotfile manager, backup system, immutable OS, fleet controller, Git replacement, or exact reproducibility system. It does not require a daemon, account, server, custom declarative language, continuous monitoring, package hooks or a central repository. No automatic destructive reconciliation. No blanket copying of `/etc` or home directories. No promise of universal application compatibility or exact package versions across distributions.

Existing tools remain useful: Snapper for recovery, Stow for existing managed dotfiles, Syncthing for user data, native package managers for software. Recognize these boundaries rather than replacing them.
## 3. User experience

Proposed CLI (names are provisional):

``` sh
sameish inspect [--json]
sameish compare HOST
sameish sync HOST
sameish export PATH
sameish apply PATH
```

`inspect` answers what makes this machine distinctive now. `compare` is read-only and shows meaningful differences with evidence. `sync` opens a review session, allows individual selections in both directions, previews changes and applies only approved operations. `export` saves selected intent and configuration in a portable profile. `apply` reviews a profile against the destination's live state.

SSH aliases and ordinary OpenSSH configuration should work. No peer enrollment beyond normal SSH access. The interface should prioritize differences, group related settings by application, hide expected differences by default (with an explanation and a way to reveal them), and make the common path easy without requiring TOML editing.

For each difference: copy local to remote, copy remote to local, keep different, defer, or exclude from future suggestions. Support selecting individual settings/hunks, not just whole files. Removal or resetting a setting to default is a distinct explicit operation. A deferred item is not an accepted difference.

Example: laptop has btop and a customized configuration; desktop lacks btop. Resolve the desktop package using its native repositories, propose installation, establish destination defaults, and offer only the source preferences that can be identified. Do not remove unrelated desktop packages or overwrite its hardware-specific values.

## 4. Architecture

Use Python, uv, pytest; start with a small CLI (Typer is a reasonable option). Rich/Textual can be introduced after discovery proves useful. SQLite is a candidate for local state; TOML/JSON plus native files for portable profiles. Avoid unnecessary frameworks.

Suggested layout (not a required scaffold):

``` text
src/sameish/
  cli.py
  core/             # models, comparison, classification, reconciliation
  providers/        # pacman, later rpm/dnf and portage; systemd, flatpak
  config/           # baseline discovery, parsers, patches
  hardware/         # read-only environment facts
  transport/        # local and SSH execution
  state/            # local decisions and peer baselines
  ui/               # later interactive review
 tests/
```

Providers expose native facts and operations; core owns comparison and decisions. Prefer capability-based providers (systemd, Flatpak) over duplicating them per distro. Detect OS from `/etc/os-release` and actual available tools. Do not assume all Linux systems use systemd. Initially support conventional Arch, later conventional Fedora (not rpm-ostree) and Gentoo. A provider reports unsupported operations explicitly.

### Data model

Use typed, versioned records. Separate observations, inferred classifications, user decisions and executable plans. A resource should carry kind, native identifier, scope, owner/provider, observed value or digest, relevant version, evidence, baseline provenance, sensitivity and portability assessment. Use stable resource identifiers within each provider; cross-provider equivalence is a separate relationship, not identity by package name. Unknown and unreadable are not absent. Do not store raw secrets in inventories.

Provider capabilities may include selected packages, installed packages, package metadata, owned files, expected digests, reference content, candidate search, service state, configuration defaults and validated application operations. Return structured errors and partial results. Use a command runner abstraction with argv, bounded execution, exit status and captured output; avoid shell interpolation. Test providers against fixtures before live integration.

## 5. Discovery: what makes a machine unique?

There is no single universal stock Arch installation. Compare resources to the most relevant available baseline, not to an imaginary pristine OS.

Output should sort findings by confidence: definitely yours (e.g. explicitly installed packages not in a base set, package-owned files with checksum mismatches), probably yours (inferred customizations), and present without a baseline (unclassified, never labeled as customizations). Report coverage for each category.

Discovery is bounded by construction: walk only named roots (`/etc`, selected XDG/home locations), do not cross filesystem or btrfs subvolume boundaries, and skip snapshot and backup trees (e.g. `.snapshots`, Timeshift, Snapper directories) even when they appear under a walked root.

### Packages

Inventory explicitly installed packages separately from dependencies, foreign/AUR packages, repositories and available upstream metadata. Pacman examples: `pacman -Qqe` (explicit), `pacman -Qqm` (foreign), `pacman -Qi` (metadata), `pacman -Ql` (owned paths). Verify command behavior on actual Arch; prefer structured libalpm access where useful, without imposing unnecessary dependencies. Foreign does not necessarily mean AUR. Explicit installation is evidence of selection, not proof of user intent; base installation packages may also be explicit.

### System configuration

Inspect `/etc` for package-owned modified files, missing owned files, unowned files, symlinks and generated state. Use package database backup checksums and integrity metadata where available (e.g. `pacman -Qii`, `pacman -Qkk`, optional pacutils). Recover exact-version original content from verified local package archives or, with explicit network permission, appropriate archives. Do not assume every installed package has recoverable originals or that checksum metadata supplies original bytes. Distinguish content changes from permissions/ownership changes. Record `.pacnew`/`.pacsave` as review signals, not ordinary preferences. Do not follow arbitrary symlinks or read sensitive files by default.

### Services and environment

Inventory enabled/masked units, user and system scopes, presets where available; distinguish enablement from runtime activity. Gather hardware/environment facts such as CPU architecture, GPU, battery presence, OS, desktop, init system and application versions. Use these to explain likely expected differences, not to infer intent with certainty. Preserve machine IDs, storage identifiers, credentials, hardware tuning and networking by default.

### Home configuration

Start with bounded discovery in XDG config locations and selected conventional dotfiles. Do not recursively ingest the entire home directory. Identify symlinks and existing Stow-managed files; avoid modifying their targets silently. Exclude caches, runtime state, browser profiles, credentials, keys, tokens and user data by default. Configs may themselves contain secrets; redact before display/export/transport. Report skipped and inaccessible areas. Application ownership of home files is often inferred, not guaranteed.

## 6. Cross-distribution package equivalence

Because the primary pair is Arch and Fedora, this matching is required for the first useful peer session.

Do not maintain a global package-name mapping database. Resolve candidates dynamically using native metadata at both ends.

1.  Gather source package name, executable paths, provided capabilities, upstream URL, desktop IDs and other useful package metadata.
2.  Ask destination provider for candidates using native repository file/capability searches, name searches and installed metadata. Example: Arch `fd` provides `/usr/bin/fd`; Fedora `dnf provides /usr/bin/fd` can identify `fd-find` if repository metadata supports it. Arch file database queries (`pacman -F`) may require an explicitly approved metadata refresh. Validate actual commands and output formats per provider/version.
3.  Rank candidates using independent evidence: executable and upstream identity are stronger together than name similarity alone. Normalize paths and URLs conservatively; do not assume every shared executable identifies the same project.
4.  Report already satisfied, strong candidate, ambiguous, unavailable or unsupported. Handle package splits and one-to-many candidates. Never silently enable repositories or install foreign packages from untrusted sources.
5.  Remember user-confirmed equivalences locally if useful, with evidence and invalidation when metadata changes. This is a cache of decisions, not a maintained global database.

The destination package manager resolves dependencies. Do not transfer dependency trees or force source versions. Package matching can be useful even before installation support exists. Flatpak IDs and remotes offer a separate portable resource model.

## 7. Configuration baselines and customization extraction

This is the central technical uncertainty. A file absent on the destination is not evidence that the entire source file is a customization. Defaults may be generated from hardware, OS, application version, locale or first-run state.

Distinguish:

-   **Distribution/application baseline:** native defaults or a trustworthy reference for the installed version and environment.
-   **Observation baseline:** first observed state, useful for future change detection but not proof of pristine defaults.
-   **Peer agreement baseline:** last accepted synchronized value/fingerprint, used for conflict detection.

Reference discovery should prefer application-supported introspection, installed schemas (e.g. GSettings), packaged templates and exact-version package content. Some configs are already sparse overrides (Git, many Kitty configs, native drop-ins); preserve that structure where semantics are understood. A packaged example is not necessarily the actual default. A newly generated reference may differ from the historical defaults when the source file was created; mark this uncertainty.

For applications that serialize complete configurations, investigate generating a clean reference on the **source machine**, then separately on the destination. A temporary HOME and XDG directories may help but are not a security sandbox. Do not launch arbitrary applications during ordinary discovery. Any experimental generation must be explicitly approved, bounded and properly isolated (filesystem, network, session services and subprocesses), and should use documented noninteractive commands where possible. Hardware visibility may be necessary for representative defaults. Do not assume all applications honor XDG or produce deterministic files.

Example (illustrative):

  --------------------------------------------------------------------------------------
  Setting        Source default   Source live    Destination default   Proposed result
  -------------- ---------------- -------------- --------------------- -----------------
  theme          light            dark           light                 dark

  font_size      12               14             12                    14

  threads        16               16             32                    32

  scale          1.5              1.5            1.0                   1.0
  --------------------------------------------------------------------------------------

Only theme and font size are candidate customizations. Even these are inferred differences, not certain evidence of deliberate edits. Preserve destination defaults for the rest. If destination lacks the application, resolve/install it first with approval, then discover defaults and re-plan configuration changes. Do not pretend an absent file is an empty baseline.

### Representation and patching

Prefer native drop-ins where supported, respecting precedence. Otherwise use lossless semantic edits for supported formats or reviewed unified diffs. A parser alone does not establish application semantics: duplicate keys, ordering, includes, arrays, comments and version changes matter. Preserve formatting and unrelated settings; if safe round-tripping is unavailable, fall back to text review. Never repeatedly apply a patch blindly to the live file. Record preconditions, detect already-applied changes, and validate resulting config where possible. Support explicit deletion/reset separately from absence.

If baseline is unknown, show the live file or selected safe hunks as unclassified; allow deliberate full-file capture only after review. Never label unknown content as a proven customization. Avoid app-specific adapters unless they offer substantial value; generic GSettings or native config mechanisms may cover many apps. Initial experiments: Git, Kitty, btop, KDE/GSettings as available. Do not attempt universal default recovery in MVP.

## 8. Comparison and synchronization

Compare native inventories, identify equivalent resources, then classify differences as portable candidates, expected environment differences, intentional local differences, unknown or conflicts. Same distro does not imply identical hardware or defaults. Cross-distro system config is conservative; distro-specific resources such as SELinux, Portage USE flags and initramfs settings are not blindly translated.

For subsequent sessions, use a three-way comparison against last agreed state:

  Agreed    Local   Remote   Result
  --------- ------- -------- -------------------------------
  A         B       A        Local changed
  A         A       C        Remote changed
  A         B       B        Converged
  A         B       C        Conflict; review
  Unknown   B       C        Difference; direction unknown

The first session between two peers has no agreed state, so every difference has unknown direction; baselines and hardware facts mainly serve to hide expected noise. From the second session onward the agreed state answers "how did they drift?" directly, without needing application defaults. This makes the agreement baseline the most important state Sameish keeps.

Timestamps are hints only. No reliable universal way to determine which preference is newer on first contact. For intentionally different resources remember the accepted pair of values, and surface subsequent changes rather than suppressing forever unless explicitly excluded. Distinguish absent, unknown, unreadable and removed. Use semantic fingerprints when reliable, raw content digests otherwise. Store only the minimum baseline necessary; no historical journal required.

### SSH transport

Use OpenSSH with normal host-key verification, aliases, jump hosts and authentication. Do not bypass host verification or forward agents by default. Prefer a compatible remote Sameish helper invoked over SSH with a versioned structured protocol (JSON/JSONL); no permanent daemon. If absent, offer explicit installation or temporary transfer of a trusted helper. Python availability and dependency compatibility are unresolved deployment details. Do not execute arbitrary remote commands derived from inventory data. Keep protocol stdout separate from diagnostics. Discovery runs unprivileged where possible; remote sudo authorization is separate and explicit. Never collect passwords or silently grant privileges.

### Apply safety

Generate a plan with target, operations, rationale, dependencies, expected before-state and validation steps. Preview before approval. Recheck preconditions immediately before writes. Use atomic file replacement where appropriate, preserve modes/ownership and security labels, and validate before reload. Optional Snapper snapshots are recovery aids, not universal rollback. Package transactions and two-host operations are not atomic together; stop on failure, report partial results and re-inspect. Update agreement baselines only after verified success or explicit acceptance. Protect SSH connectivity; do not automatically apply network/authentication changes. Never delete packages or files merely because a peer lacks them.

## 9. Local state and exports

Proposed local state under `$XDG_STATE_HOME/sameish` (default `~/.local/state/sameish`), with restricted permissions. Store peer identities, agreed fingerprints, accepted differences, exclusions and optional equivalence cache. Bind peer records to verified identity rather than hostname alone. After a successful session both peers record the same agreement, so either can initiate the next one. Key agreements by resource and peer set (not only by peer pair) so that a third machine can join later without conflicting pairwise records. Do not require state for first inspection. No mandatory history or Git commits.

Portable exports are optional, versioned and human-readable: manifest, package selections with discovery evidence, services, selected native files or patches, baseline provenance and local-only exclusions. Never export secrets by default. Validate paths against traversal and symlink attacks when importing; treat profiles and remote inventory as untrusted data. A profile is a proposed intent bundle, not an authoritative desired-state controller.

## 10. Prototype implementation plan

### Phase 0 --- read-only Arch discovery (implement first)

Build a small CLI and typed inventory schema. Implement OS detection, explicit/foreign package inventory, `/etc` ownership and modification classification, enabled systemd services, basic hardware facts, and bounded home config candidate discovery. Produce concise human output and versioned JSON. Include evidence and coverage warnings. No writes to managed files, package installs, sudo escalation, network refreshes, application launches, SSH or TUI required. Avoid persisting raw sensitive contents. Test against fixtures and run on a real Arch system with user permission.

Example output categories (not actual measurements): explicit packages; foreign packages; modified owned configs; unowned config candidates; generated/ignored files; enabled services; home config candidates; unreadable/unknown resources. Report baseline recovery coverage separately from modification detection.

### Phase 1 --- baseline experiments and capture

Recover exact package reference content from available local archives; compare a few representative home configurations using documented introspection and templates. Measure how often meaningful customizations can be extracted. Add reviewed export of selected resources. Test import planning against a clean Arch VM. Implement no broad automatic home sync until evidence supports it.

### Phase 2 --- peer comparison

Add SSH read-only inventory exchange. Add the Fedora read-only provider (it also gives the Fedora machine single-machine `inspect`) and test dynamic package matching (including fd/fd-find) on actual repository metadata, since the primary pair is Arch/Fedora. Implement minimal peer agreement state, stored on both peers, and conflict detection. Cross-distro portable config comparison can precede full package sync.

### Phase 3 --- selective application

Implement reviewed package installation, selected safe config changes and service operations, with preconditions, verification and failure handling. Add interactive cherry-picking, bidirectional plans and optional snapshots. Test divergent VMs before real machines. Add Gentoo provider later, including native Portage world/sets, USE policy and provenance without reimplementing Portage's resolver. Emergence may eventually consume Sameish profiles.

## 11. Prototype acceptance criteria

-   Read-only inspection runs on an existing Arch installation without requiring prior Sameish setup.
-   Explicit and dependency packages are distinguished; foreign packages are identified without assuming AUR.
-   Modified package-owned configs and unowned candidates are distinguishable, with evidence and uncertainty.
-   Missing, unreadable and unsupported resources are reported accurately.
-   Home discovery is bounded and does not leak credentials or traverse arbitrary symlinks.
-   Human and JSON output are useful, deterministic for unchanged observations, and do not imply unsupported certainty.
-   Fixture tests cover package parsing, missing metadata, permission errors, symlinks, secret exclusions and partial discovery.
-   Core models do not assume pacman package names, Arch paths or a single distribution.
-   No system modifications occur during inspection.

## 12. Instructions to the coding agent

Start with Phase 0, not the complete architecture. Inspect the available repository and runtime before choosing dependencies. If not running on Arch, use fixtures and clearly distinguish fixture results from live validation. Implement a small vertical slice end-to-end, document commands and limitations, and provide tests. Do not install dependencies on the user's host, elevate privileges, modify configuration or launch applications without approval. Do not fabricate inventories or claim commands were validated when they were not.

Report which native metadata is available, which assumptions failed, what percentage of relevant files can be classified and where baselines cannot be recovered (with denominators and coverage limits). Keep the initial implementation simple; defer abstractions until needed. The proposed directory structure and library choices are guidance, not requirements.

Open questions: package metadata matching accuracy across distros; reliable source default recovery for generated home configs; safe remote helper deployment; stable peer identity; lossless config editing and application compatibility. Resolve these through experiments, not a universal mapping database or speculative framework.

The guiding tests: Can a user quickly see what makes their machine uniquely theirs before an upgrade or migration? If the laptop died tomorrow, would Sameish's captured information save meaningful setup time on a replacement? After weeks of independent use, can the user understand how two machines drifted and selectively reconcile them, without ever having changed their normal Linux workflow?
