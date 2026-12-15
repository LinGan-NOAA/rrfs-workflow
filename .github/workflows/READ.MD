# HPC Standard Bash CI

> **Audience:** Repository code managers, administrators, and CI developers
>
> **Status:** **Complete**
>
> **Workflow:** `hpc_standard_bash`
>
> **Baseline:** `bash_ci_f1214`
>
> **Process registry:** `12150912_task`
>
> **Canonical reusable workflows:** [NOAA-EMC/omd-ci-workflow](https://github.com/NOAA-EMC/omd-ci-workflow)

This guide describes the completed HPC Standard Bash CI: its trust boundaries,
checks, consumer configuration, exclusions, regression tests, and operational
troubleshooting. The workflow enforces an automatable subset of HPC/NCO Bash
conventions. It does not execute repository scripts.

## CI status

| CI workflow or component | Status | Notes |
| --- | --- | --- |
| `hpc_standard_bash.yml` | **Complete** | Read-only Bash analyzer and artifact producer. |
| `hpc_standard_bash_pr_comment.yml` | **Complete** | Supporting component of the completed Bash CI; publishes the sanitized result to a PR. |
| `NCO_Consistency_Implementation_Standard.yml` | **Under development** | Implementation-standard checks. |
| `NCO_Consistency_Python.yml` | **Under development** | Python lint and test checks. |
| `NCO_Consistency_Yamllint.yml` | **Under development** | General YAML lint checks. |
| `NCO_Consistency_Yamllint_Scientific_Hierarchical.yml` | **Under development** | Scientific configuration and duplicate-key checks. |
| `NCO_Consistency_Bash.yml-rm` | **Under development** | Archived filename; not currently a runnable GitHub Actions workflow. |
| `docs.yml` | **Under development** | Documentation build and artifact workflow. |

## Documentation style

The HTML documentation built by `docs.yml` uses a restrained, accessible
palette and system-font fallbacks. GitHub Markdown uses the reader's own
rendering theme; colors and fonts are therefore guaranteed only in the Sphinx
HTML artifact.

| Element | Font / color | Use |
| --- | --- | --- |
| Body text | Inter, Segoe UI, system sans-serif; `#1E293B` | Readable prose and tables. |
| Headings | Navy `#0B3D91` | Primary hierarchy and section navigation. |
| Code and diagrams | JetBrains Mono, Fira Code, Consolas, monospace | Commands, paths, and fixed-width diagrams. |
| Pass / complete | Green `#15803D` | Successful or complete state. |
| Warning / in progress | Amber `#B45309` | Caution and work in progress. |
| Failure | Red `#B91C1C` | Failed checks and blocking conditions. |
| Information | Blue `#0369A1` | Supporting information. |

Use one top-level heading, sequential section headings, concise paragraphs,
fenced code blocks with a language identifier, and tables for comparable
structured information. Avoid color as the only means of communicating
status.

## Architecture

The Bash CI separates untrusted static analysis from the optional privileged
PR-comment operation. Both reusable workflows are maintained centrally and
should be referenced by immutable commit SHA in consumer repositories.

```text
Consumer repository
       |
       +-- push / pull_request / workflow_call
       |        |
       |        v
       |   hpc_standard_bash.yml
       |   read-only token; no repository scripts executed
       |        |
       |        +-- validate policy and candidate files
       |        +-- run ShellCheck and convention checks
       |        +-- create sanitized summary and artifact
       |                    |
       |                    v
       |              ci_artifact_bash
       |                    |
       +-- workflow_run (completed; protected default branch)
                |
                v
          hpc_standard_bash_pr_comment.yml
          actions:read, pull-requests:write, contents:none
          quarantine artifact; update one sticky PR comment
```

### File inventory

| Purpose | Repository path |
| --- | --- |
| Analyzer workflow | `.github/workflows/hpc_standard_bash.yml` |
| PR commenter workflow | `.github/workflows/hpc_standard_bash_pr_comment.yml` |
| Exclusion manifest | `.github/workflows/exclude_file_hpc_standard_bash.lst` |
| Summary and log helper | `.github/workflows/tools/hpc_standard_bash_summary.py` |
| Regression suite | `.github/workflows/tools/regression_test/regression_test_hpc_standard_bash.py` |
| Regression fixtures | `.github/workflows/tools/canned_data/` |

The analyzer exits successfully and records `NO_TARGETS:` if no eligible Bash
files remain after discovery and exclusions. Its `ci_artifact_bash` bundle
contains the central log, Checkstyle reports, exclusion results, and inline
skip directives. A sanitized summary is also written to
`$GITHUB_STEP_SUMMARY`.

## Analyzer checks

The analyzer uses read-only permissions and performs static checks only. It
does not source or execute candidate scripts.

| Check | Requirement |
| --- | --- |
| `security_symlink` | Symlink targets must resolve within the workspace. |
| `security_filename` | Candidate paths must not contain forbidden control characters. |
| Target-file gate | Candidate must be a readable regular file, no larger than 10 MiB, contain no NUL bytes, and have an allowed text MIME type. |
| `bash_shellcheck` | ShellCheck v0.10.0 runs in Bash mode with the approved HPC/NCO exclusion list. |
| `shebang_script` | The first line must be exactly `#!/bin/bash`. |
| `bash_setx` | An active `set -x` or `set -o xtrace` is required. |
| `bash_exitzero` | An unconditional final `exit 0` is prohibited; conditional early exits are allowed. |

The workflow discovers candidates from configured paths and supported naming
patterns, prunes known non-source directories, applies the exclusion manifest,
and then runs checks. A file excluded by policy is not linted.

## Consumer setup

Add the exclusion manifest to the target repository's base branch. Reference
the reusable analyzer from a thin caller workflow, pinning the reusable
workflow to a reviewed 40-character commit SHA:

```yaml
name: hpc_standard_bash
"on":
  push:
  pull_request:
  workflow_dispatch:

permissions:
  actions: read
  contents: read

jobs:
  hpc-bash:
    uses: NOAA-EMC/omd-ci-workflow/.github/workflows/hpc_standard_bash.yml@<40-character-SHA>
    permissions:
      actions: read
      contents: read
    with:
      exclude_file: .github/workflows/exclude_file_hpc_standard_bash.lst
      source_path: SCRIPTDIR:ush:ush/bash_utils:dev/ush
      artifact_name: ci_artifact_bash
      workspace_artifact_dir: ""
      timeout_minutes: 30
```

The optional PR commenter must be called from a protected default-branch
`workflow_run` workflow. It needs `actions: read` and
`pull-requests: write`, but not `contents` access. It must not check out PR
code. Pin its reusable workflow to a reviewed commit SHA as well.

## Exclusions and skips

The exclusion manifest is passive data, not shell input. It must be present
on the trusted base branch and pass the analyzer's size, text, NUL-byte, and
rule validation checks.

| Rule type | Example | Behavior |
| --- | --- | --- |
| Directory (`DIR`) | `./sorc/_workaround_/*` | Prunes or skips the selected directory subtree. |
| Extension (`EXT`) | `*.env` | Excludes files with the matching extension. |
| Exact file (`FILE`) | `./sorc/app_build.sh` | Excludes one repository-relative file. |
| Glob (`GLOB`) | `./ush/test_[0-9]?.sh` | Matches within path components; `*` does not cross `/`. |

Unsafe absolute paths, traversal (`..`), shell metacharacters, and malformed
patterns are rejected.

Inline directives are recorded in the artifact:

```bash
# ci-skip: all
# ci-ignore: bash_setx
# shellcheck disable=SC2045
```

`ci-skip: all` skips the file. `ci-ignore` suppresses named convention checks.
ShellCheck suppressions should name the specific rule. For pull requests,
global overrides are maintainer-applied labels such as
`ci-override:bash_setx`; PR body text is not an override. Trusted push or
manual-dispatch commit messages may use supported `ci-ignore` directives.

## Development-mode SHA bypass

`development_mode_sha_bypass` is a workflow-level setting, not a
`workflow_call` input.

| Value | Intended use | Effect |
| --- | --- | --- |
| `NO` | Production/default-branch operation | Enforces central workflow SHA resolution and verification before fetching the summary helper. |
| `YES` | Standalone branch testing only | Uses the trusted local summary helper and emits a development-mode warning. |

Set the bypass to `NO` before promoting workflow changes to the canonical
repository or production consumers.

## Regression testing

Run the hermetic compatibility suite before changing the analyzer or its
summary helper. It exercises YAML parsing, Bash syntax, policy helpers,
security checks, artifacts, and summary rendering using canned fixtures.

Linux:

```bash
python3 -I .github/workflows/tools/regression_test/regression_test_hpc_standard_bash.py -v
bash -n .github/workflows/tools/canned_data/exrrfs_analysis_gsi.sh
```

Windows requires Git for Windows Bash and Python on `PATH`:

```powershell
python -I .github\workflows\tools\regression_test\regression_test_hpc_standard_bash.py -v
```

The canned `exrrfs_analysis_gsi.sh` file is syntax-checked only; it is not
executed by the suite.

## Troubleshooting

| Log tag or symptom | Likely cause | Resolution |
| --- | --- | --- |
| `missing_exclude_file` | Manifest is missing from the trusted base branch. | Commit the manifest to that branch and verify the caller's `exclude_file` path. |
| `invalid_exclude_rule` | Rule contains traversal, an absolute path, or unsupported syntax. | Replace it with a valid repository-relative `DIR`, `EXT`, `FILE`, or `GLOB` rule. |
| `security_symlink` | A symlink escapes the workspace. | Remove it or point it to an in-workspace target. |
| `invalid_target_filetype` | Candidate is oversized, binary, unreadable, or not an allowed text type. | Remove it from scanned source paths or exclude the appropriate directory. |
| `shebang_script` | Shebang differs from `#!/bin/bash`. | Correct the shebang or use an approved, documented exception. |
| `bash_setx` | No active Bash tracing directive was found. | Add `set -x` / `set -o xtrace`, or document a justified exception. |
| `bash_exitzero` | Final executable statement is unconditional `exit 0`. | Remove it so the caller receives the real command status. |
| `bash_shellcheck` | A ShellCheck finding is not in the approved exclusion list. | Fix the finding or add a narrowly justified inline suppression. |

For detailed diagnostics, inspect `$GITHUB_STEP_SUMMARY` and download
`ci_artifact_bash`. The artifact preserves full logs and Checkstyle XML files.
The analyzer limits candidate files to 10 MiB and bounds the rendered summary
to protect the GitHub UI; consult the artifact for complete findings.
