# Cross-platform security patching

`acidbase patch` is a cross-platform driver for owner-wide dependency security patching.
It runs the same flow on Windows pwsh and Ubuntu/WSL bash: finds the owner's repositories using a vulnerable dependency at-or-below a version threshold, applies the bump (via `uv` for PyPI packages, and via `npm` or `pnpm` for npm packages, whichever lockfile the project keeps), publishes the fix (push or PR), and verifies that Dependabot alerts close.
The string `pip` is GitHub's SBOM/Dependabot label for the PyPI ecosystem; acidbase does not call `pip` directly, it drives `uv`.
Likewise, `npm` is the label of the ecosystem GitHub files pnpm projects under too.

## Prerequisites

- `git` and `gh` (authenticated via `gh auth login`) on PATH for every run.
- `uv` on PATH when `--ecosystem pip` (default).
- `npm` or `pnpm` on PATH when `--ecosystem npm`, whichever owns the project's lockfile.
  A repo whose package manager is missing reads `NOTOOL` and is left untouched.
  The pnpm path expects pnpm 10 or newer, which reads overrides from `pnpm-workspace.yaml`.
- A clone of every affected repo on disk; `acidbase patch` skips repos that
  cannot be located locally and prints them as `MISSING`.
- Optional: a `[profiles.<RepoName>]` block in
  `acidbase/config/security_patch.toml` for any repo whose checkout path,
  publish flow, or `npm_dir` deviates from the defaults.

## Quick start

Recommended: read the alert table first, then copy the suggested invocation.

```bash
# 1. List Dependabot alerts owner-wide; the `Advisory` column contains the
#    exact CVE/GHSA you should pass to --cve, and a "Suggested patch commands"
#    block at the bottom prints the ready-to-paste --new-version per package.
uv run acidbase alerts --owner <github-owner>

# 2. Run the patch flow with --max-vulnerable omitted; the scan defaults to
#    "any version strictly below --new-version".
uv run acidbase patch \
    --owner <github-owner> \
    --dep GitPython \
    --new-version 3.1.50 \
    --cve CVE-2026-42215

# Or, when you really need a tighter window (e.g. backporting an old fix):
uv run acidbase patch \
    --owner <github-owner> \
    --dep GitPython \
    --max-vulnerable 3.1.49 \
    --new-version 3.1.50 \
    --cve CVE-2026-42215
```

The command prints a *Vulnerable repositories* table from the SBOM scan, then
walks each affected repo and ends with a *Summary* table including a
post-run `Alert` column (`FIXED` / `OPEN` / `-`).

The suggested commands are targeted with one `--repo` per repository that
showed the alert (`--repo` is repeatable), so `patch` re-checks only those
repos instead of re-scanning every repository of the owner. An optional
owner-wide sweep command follows for repos the alert list can miss.

## Patching every alert of one repository: `acidbase repopatch`

When one repository has many alerted packages, `repopatch` bumps all of them
in one run. `acidbase alerts --repo <name>` prints the line whenever it finds
more than one patchable package.

```bash
uv run acidbase repopatch --owner <github-owner> --repo <name> --dry-run
uv run acidbase repopatch --owner <github-owner> --repo <name>
```

- **Plan from one alerts query.** Open alerts are grouped per package, folding
  pip spellings such as `GitPython`/`Gitpython`; each package targets the
  highest patched version among its alerts. Packages without a patched version,
  or in an ecosystem acidbase cannot bump, are listed as `Manual`.
- **One commit per package.** Each bump is the same per-repo step `patch` runs (clean-tree preflight, rebase, `uv add --no-sync`, `npm install` or `pnpm install --lockfile-only`, lock check, export refresh).
  The commit message names the advisories it closes (first three plus a count).
- **Failures stay contained.** A bump that fails after editing files (`UVADDFAIL`, `NPMADDFAIL`, `EXPORTFAIL`, `COMMITFAIL`) is reverted and the run continues.
  A repository-level problem (`DIRTY`, `GITERROR`, `MISSING`, `NOTUV`, `NOTNPM`, `NOTOOL`, `SELFSKIP`, unsupported lockfile) stops the run and leaves the tree untouched; the remaining packages are reported as not attempted.
- **One push at the end**, so CI runs once. Successful commits still ship when
  other packages failed; if the push itself fails, their rows read `PUSHFAIL`.
- **Verification** checks each bumped or already-satisfied package against
  origin's manifest and fills the `Alert` column.

`--dep` (repeatable) and `--severity` narrow the plan exactly like the same
flags on `alerts`. Only the `push` strategy is supported for now.

## CLI reference

| Flag                     	| Default    	| Purpose                                                                                                                                                                                                                    	|
| -------------------------	| -----------	| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------	|
| `--owner`                	| required   	| GitHub org/user owning the repos to scan                                                                                                                                                                                   	|
| `--dep`                  	| required   	| Dependency name (case-insensitive)                                                                                                                                                                                         	|
| `--max-vulnerable`       	| optional   	| Inclusive upper bound (PEP 440). When omitted, the scan matches any version strictly below `--new-version`                                                                                                                 	|
| `--new-version`          	| required   	| Target version: `uv add --no-sync <dep>>=<new>`                                                                                                                                                                            	|
| `--cve`                  	| required   	| Advisory ID written into the commit message; accepts either CVE or GHSA, copied from the `Advisory` column in `acidbase alerts`                                                                                            	|
| `--config`               	| auto-detect	| Path to a `security_patch.toml` override                                                                                                                                                                                   	|
| `--strategy`             	| `push`     	| `push` (commit + push to default branch) or `pr` (open a PR)                                                                                                                                                               	|
| `--dry-run`              	| off        	| Do everything but skip uv/git/gh side effects                                                                                                                                                                              	|
| `--skip-verify`          	| off        	| Bypass the Dependabot polling step                                                                                                                                                                                         	|
| `--sync-env`             	| off        	| pip only: after each successful bump, run `uv sync --frozen` in that repo so its local venv gets the fix immediately; auto-skipped when the venv is not native to the executing side                                       	|
| `--verify-max-wait-sec`  	| 180        	| Total budget for verification polling                                                                                                                                                                                      	|
| `--verify-poll-every-sec`	| 15         	| Interval between verification polls                                                                                                                                                                                        	|
| `--ecosystem`            	| `pip`      	| Which SBOM/Dependabot ecosystem to scan and patch. `pip` (default) targets PyPI entries and drives `uv`; `npm` targets npm entries and drives `npm` or `pnpm`, per the project's lockfile, with an overrides fallback.     	|

## Config file

The committed default lives at
`acidbase/config/security_patch.toml`. Resolution order when `--config`
is not passed:

1. `$ACIDBASE_SECURITY_CONFIG` env var, if it points to an existing file
2. The first `config/security_patch.toml` walking up from the current cwd

A minimal example (replace placeholders with your real paths):

```toml
[defaults]
# Roots are tried in order; the first one whose `<root>/<repo>` exists wins.
roots = [
    "C:/path/to/your/repos",
    "//wsl.localhost/<distro>/home/<user>",
    "/home/<user>",
]
# Repos always skipped during scans (empty mirrors, study-only forks, archived).
skip = ["study-fork", "archived-repo"]
# Default push command. `{branch}` and `{repo}` are filled in at run time.
push_command = ["git", "push", "origin", "{branch}"]

# Per-repo override: a repo checked out under two different casings.
[profiles.SomeRepo]
locals = ["somerepo", "SomeRepo"]

# Per-repo override: a repo with a custom publish wrapper and non-standard root.
[profiles.custom-app]
paths = [
    "D:/projects/custom-app",
    "//wsl.localhost/<distro>/home/<user>/custom-app",
]
push_command = ["uv", "run", "custom-app", "push"]
```

### Path resolution

For a repo `<Repo>` the resolver tries, in order:

1. Per-repo `paths = [...]` — first existing wins
2. Per-repo `path = "..."` — single absolute path
3. `defaults.roots` joined with per-repo `locals` (or `local`, or the repo
   name verbatim) — first existing wins

Anything still unresolved is reported as `MISSING` in the summary; nothing
fails the batch.

### Push command templating

Both `defaults.push_command` and per-repo `push_command` are argv lists. The
tokens `{branch}` and `{repo}` are filled at runtime. Any other placeholder
will raise loudly so a typo is impossible to ship silently.

Examples:

- `["git", "push", "origin", "{branch}"]` — vanilla, default
- `["uv", "run", "{repo}", "push"]` — wrapper CLI per repo
- `["make", "release"]` — bespoke makefile target

## Strategies

- **`push`** (default): commits land on the default branch and the resolved
  `push_command` runs. Mirrors the runbook exactly.
- **`pr`**: a feature branch `security/<dep>-<version>` is created from the
  freshly-pulled default branch, the bump is committed there, the branch is
  pushed, and `gh pr create` opens a PR. Auto-merge with squash is enabled
  best-effort via `gh pr merge --auto --squash`; failure to enable auto-merge
  does not fail the row (annotated in the `Note` column instead).

## Virtual environments are never synced by default

The pip flow moves `pyproject.toml`, `uv.lock`, and any verifiable uv-export
`requirements*.txt` — nothing else. The bump runs `uv add --no-sync`, so the
target repo's `.venv` is never synced, created, or replaced. This matters for
mixed-platform checkouts: a syncing `uv add` from the "wrong" side (Windows
uv reaching a `\\wsl.localhost\` checkout when the WSL routing in
`shell.run` cannot apply, or WSL-side acidbase against an `/mnt/c` repo)
treats the foreign-platform venv as invalid and rebuilds it — which is how a
Linux `.venv` got gutted over the 9P share (`lib/` deleted, then a fatal
error on the dangling `lib64` symlink) during the cryptography 50.0.0 run.
After pulling a security bump, refresh each repo's environment on its native
side with `uv sync` when you next work there.

Opt in per run with `--sync-env` to refresh environments eagerly: after each
`DONE` bump the flow additionally runs `uv sync --frozen` (installing exactly
the just-committed lock, never rewriting it). The sync keeps the same safety
envelope by running only when the venv is native to the uv performing it:

- `.venv` absent — sync; the executing side creates a fresh native env.
- POSIX `bin/` layout + WSL-routed repo or POSIX host — sync (distro-native uv).
- Windows `Scripts/` layout + Windows host — sync.
- Foreign or unrecognisable layout — skipped with `env sync skipped: ...` in
  the Note; run `uv sync` on the repo's native side instead.

A failed sync never fails the row (the security commit already landed): the Note gains `env sync failed: <tail>`, and a success gains `synced env`.
Runs in the npm ecosystem ignore the flag: `npm install` already updates `node_modules`, and the pnpm path leaves it alone on purpose, so we run `pnpm install` ourselves when we next work in the project.

## Repositories in mirror mode

A repository in mirror mode keeps its code off GitHub and publishes only its
dependency manifests to a private GitHub repository of the same name (see
[Dual-publish workflow](./dual_push.md#mirror-mode)). The patch flow finds it
like any other repository: the owner listing includes the mirror, Dependabot
alerts and the SBOM come from the mirror's manifests, and the checkout is
resolved by name as usual. Two things differ:

- Without a `push_command` in its own profile block, a mirror-mode checkout
  publishes with `uv run --frozen acidbase push --to both`. That command ranks
  above `defaults.push_command`, because a bare `git push origin` would update
  only the code remote, and verification would wait in vain for the mirror.
- `--strategy pr` falls back to the push strategy for such a repository, since
  GitHub holds no code to open a pull request on.

The `git pull --rebase origin` before each bump reaches the code remote, so that
server has to be reachable for the run.

## Verification

Once all bumps are pushed/PR'd, the verifier polls
`/repos/{owner}/{repo}/dependabot/alerts` per repo. A repo is marked `FIXED`
when zero open alerts remain for the package. The poll loop sleeps
`verify-poll-every-sec` between rounds and gives up after
`verify-max-wait-sec`, marking the remainder as `OPEN`. An `OPEN` row almost
always means the dep is pulled in transitively; bump the *parent* and rerun.

## Worked example: GitPython CVE-2026-42215

```bash
uv run acidbase patch \
    --owner <github-owner> \
    --dep GitPython \
    --max-vulnerable 3.1.49 \
    --new-version 3.1.50 \
    --cve CVE-2026-42215 \
    --strategy push
```

Expected final table:

```text
Repo        Path                            Status Note                 Alert
repo-a      C:/projects/repo-a              DONE   bumped to >=3.1.50   FIXED
repo-b      C:/projects/repo-b              DONE   bumped to >=3.1.50   FIXED
repo-c      C:/projects/repo-c              DONE   bumped to >=3.1.50   FIXED
repo-d      C:/projects/repo-d              DONE   bumped to >=3.1.50   OPEN
```

A row ending in `OPEN` (e.g. `repo-d` here) means the bump did not move
the *resolved* version because the dep is transitive. Force-resolve and
rerun:

```bash
uv lock --upgrade-package gitpython
uv run acidbase patch ...   # rerun until everyone is FIXED
```

## Multiple requirements files (subdirectory exports)

Some repos ship more than one requirements file derived from the same uv
project — for example a service subtree that needs a flat, hash-free pin set
for its Docker build:

```text
vlc/
  pyproject.toml
  uv.lock
  requirements.txt                 # root export (uv export --frozen ...)
  producer/requirements.txt        # secondary export for the producer image
```

The secondary file is stamped with the command that produced it:

```text
# This file was autogenerated by uv via the following command:
#    uv export --no-hashes --no-dev -o producer/requirements.txt
```

Dependabot scans every manifest, so it can flag `producer/requirements.txt`
(e.g. `authlib==1.6.5`) even when the root project is already patched
(`authlib>=1.6.12`, lock resolves `1.7.2`). The patch flow handles this:

1. If the root `uv.lock` already satisfies `--new-version`, `acidbase` skips
   `uv add` (so an already-patched root does not trip a spurious
   `UVADDFAIL`) and proceeds straight to refreshing exports.
2. Every tracked `requirements*.txt` that still pins the target dep below the
   threshold is inspected. A **uv-export artifact** (identified by the
   autogenerated header) is regenerated by re-running *its own recorded*
   `uv export … -o <that file>` command — which re-pins all of its lines
   consistently from the current lock, not just the one dependency. As a
   safety guard, acidbase only executes a header command that is verifiably
   `uv export` writing back to that same file.
3. A genuinely **hand-maintained** requirements file (no uv-export header)
   is *not* auto-edited; it is surfaced in the `Note` column as needing a
   manual edit, so a hand-pinned file is never silently rewritten.
4. Verification reads the exact manifest the Dependabot alert was filed
   against (e.g. `producer/requirements.txt`), so a fix in a subdirectory
   export is confirmed on that file rather than masked by an already-patched
   root manifest.

The `Note` column makes the action explicit, e.g.
`root already >= 1.6.9; regenerated producer/requirements.txt`.

## npm ecosystem

When a Dependabot alert is for an npm package (label `npm:` in the alert table, manifest `package-lock.json` or `pnpm-lock.yaml`), pass `--ecosystem npm` to the same `acidbase patch` invocation.
The scan, patch, publish, and verification stages all switch to npm-ecosystem tooling without affecting any pip flow.
GitHub files pnpm projects under the same `npm` ecosystem, so there is no separate `pnpm` value: the project's lockfile decides which package manager runs.

What the npm backend does, per repo:

1. Discovers vulnerable repos via the **Dependabot alerts endpoint**
   (`/repos/{owner}/{repo}/dependabot/alerts`), not the SBOM. GitHub's
   SBOM uses bare names for npm entries (the ecosystem only appears in
   `externalRefs[].referenceLocator` as a PURL such as
   `pkg:npm/yaml@2.8.1`) and is empirically flaky for repos with large
   npm trees. Open alerts are the source-of-truth; `--max-vulnerable`
   and `strict_below` are *not* applied because the alert already
   encodes the vulnerable range.
2. Resolves the project directory from `profiles.<Repo>.npm_dir` in `security_patch.toml`, otherwise auto-detects the unique directory holding a `package-lock.json` or `pnpm-lock.yaml` outside `node_modules/` and dot-directories.
3. Refuses to guess on unsupported lockfiles (`yarn.lock`, `bun.lockb`) and on a directory holding both `package-lock.json` and `pnpm-lock.yaml`, and reports `UNSUPPORTED_LOCKFILE`.
   A repo whose package manager is not on PATH reads `NOTOOL`.
4. Reads the current resolved version from the lockfile.
   In `pnpm-lock.yaml` a dependency counts at its lowest resolved copy, because pnpm keeps every version some dependent asks for, and one old copy keeps the advisory open.
   If it is already `>= --new-version`, the row is `NOOP` and nothing else runs.
5. With `package-lock.json`, runs `npm install <dep>@^<new-version>`. If the lockfile
   moves to `>= --new-version`, the row commits the `package.json` and
   `package-lock.json` delta and is reported as `DONE`.
6. If `npm install` does *not* move the resolved version (the usual
   transitive case), acidbase inserts `overrides[<dep>] = "^<new>"` into
   `package.json` and re-runs `npm install`. If the lockfile then
   resolves to `>= --new-version`, the row is `DONE`; otherwise it is
   `NPMADDFAIL` with a note describing the resolved version.
7. With `pnpm-lock.yaml`, every pnpm call is `pnpm install --lockfile-only`, so only `package.json`, `pnpm-lock.yaml` and `pnpm-workspace.yaml` move.
   `node_modules` is never rebuilt and no lifecycle script runs, the same promise the uv path keeps with `--no-sync`, so we run `pnpm install` ourselves when we next work in the project.
   A direct dependency first gets its plain range raised in `package.json`, keeping `^`, `~` or an exact pin as it was and the file's own formatting.
   When that leaves an old copy, or the dependency is only transitive, `overrides[<dep>] = "^<new>"` goes into `pnpm-workspace.yaml`, which the bump creates when the project has none.
   pnpm 10 and later read overrides only there, and pnpm 11 ignores the `pnpm.overrides` field of `package.json` without a warning.
   The edit keeps the file's comments and other settings, and the row is `DONE` once every copy reaches `>= --new-version`, otherwise `NPMADDFAIL` naming the lowest copy.
   We avoid `pnpm add`: in lunawave's workspace, pnpm 11.0.8 ignored its `--lockfile-only` and installed all 249 packages.
8. The verifier inspects `<npm_dir>/package-lock.json`, or `<npm_dir>/pnpm-lock.yaml` when origin has no npm lockfile there, on `origin/<branch>` after publish, and reports `FIXED`/`OPEN`.
   Without an `npm_dir`, it reads the directory the bump discovered.

Example (bracket's `npm:yaml` advisory, frontend lockfile):

```bash
uv run acidbase patch \
    --owner <github-owner> \
    --repo bracket \
    --dep yaml \
    --new-version 2.8.3 \
    --cve CVE-2026-33532 \
    --ecosystem npm
```

An `npm_dir` override is needed only when a repo keeps lockfiles in several directories, where discovery refuses to guess.
bracket keeps one anyway, pinning the lookup to its `frontend/`:

```toml
[profiles.bracket]
npm_dir = "frontend"
```

## Companion command: `acidbase alerts`

While `acidbase patch` performs end-to-end remediation, day-to-day situational
awareness is best served by the lighter-weight `acidbase alerts` subcommand.
It works the same on Windows pwsh and Ubuntu/WSL bash.

All Dependabot alerts in a single repository:

```bash
uv run acidbase alerts --owner <github-owner> --repo <repo>
```

All alerts across every non-archived, non-empty repo of the owner (skip list
from `config/security_patch.toml` is honoured):

```bash
uv run acidbase alerts --owner <github-owner>
```

Filter by one or more packages (case-insensitive, repeatable):

```bash
uv run acidbase alerts --owner <github-owner> --dep GitPython
uv run acidbase alerts --owner <github-owner> --dep GitPython --dep requests
```

State and severity filters:

```bash
uv run acidbase alerts --owner <github-owner> --state all
uv run acidbase alerts --owner <github-owner> --severity critical --state open
```

### Output columns

`Repo`, `#` (alert number), `State`, `Severity` (color-coded), `Package`
(prefixed with the ecosystem when known, e.g. `pip:GitPython`),
`Vulnerable` (the advisory's vulnerable version range), `Patched` (first
patched version), `Advisory` (CVE preferred, GHSA fallback), `Manifest`
(lockfile/manifest the alert was found in). A dim summary line at the
bottom restates the active filters and the alert count, followed by a
`Suggested patch commands` block with one ready-to-paste
`uv run acidbase patch ...` invocation per affected package (using the
highest patched version seen for that package and its first known
advisory ID).

### Typical follow-up

```bash
# 1. Triage owner-wide:
uv run acidbase alerts --owner <github-owner> --state open --severity high
# 2. Drill into one repo:
uv run acidbase alerts --owner <github-owner> --repo <repo> --state all
# 3. Patch every affected repo for that one package:
uv run acidbase alerts --owner <github-owner> --dep <Pkg>   # confirm the scope
uv run acidbase patch  --owner <github-owner> --dep <Pkg> --max-vulnerable <V> \
                       --new-version <V+1> --cve <CVE>
```

## Troubleshooting

- **`Missing required tools on PATH`** — install `git`, `gh`, or `uv` and
  retry. The CLI bails before any side effects when a tool is missing.
- **Repo flagged `DIRTY`** — clean or stash local changes before rerunning.
  The tool refuses to commit on top of an existing diff to keep the security
  commit reviewable.
- **Repo flagged `NOTUV`** — only uv-native repos are patched automatically.
  Migrate the repo to uv first, then rerun.
- **Repo flagged `PUSHFAIL` only on certain repos** — the per-repo
  `push_command` likely needs auth or env vars the default `git push` does
  not. Inspect the `log` field on the result (or rerun with `--dry-run` and
  examine the planned argv).
