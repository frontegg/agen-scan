# Reference

Every command, flag, environment variable and exit code of `agen-scan` 1.0.0rc1 (image tag `1.0.0-rc1`).
Back to the [README](../README.md).

- [Commands](#commands)
  - [agen-scan scan](#agen-scan-scan)
  - [agen-scan fetch-export](#agen-scan-fetch-export)
  - [agen-scan fetch-claude](#agen-scan-fetch-claude)
  - [agen-scan inspect](#agen-scan-inspect)
  - [The ./agen-scan wrapper](#the-agen-scan-wrapper)
- [Device collector](#device-collector)
- [Environment variables](#environment-variables)
- [Exit codes](#exit-codes)
- [Docker](#docker)
  - [Image tags](#image-tags)
  - [Pin by digest](#pin-by-digest)
  - [Check the image](#check-the-image)
  - [Image facts](#image-facts)
  - [Offline computer](#offline-computer)
  - [File ownership, SELinux and Podman](#file-ownership-selinux-and-podman)
  - [Docker Compose](#docker-compose)
- [Run in CI](#run-in-ci)

## Commands

`agen-scan --version` prints the core version and, when it is installed, the
local model version with its manifest hash:

```text
agen-scan 1.0.0rc1
agenscan-model 1.0.0rc1 (manifest f27de70fb643)
```

In the image, the command is the entry point: `docker run --rm frontegg/agen-scan:1.0.0-rc1 --version`.

### agen-scan scan

Scan one or more inputs and write the report. Give at least one input. Each
input flag can be given more than once.

| Flag | Meaning |
|---|---|
| `--claude-export PATH` | The Claude export (organization data export): a ZIP file, or a folder of ZIP parts. In a folder, it reads every ZIP and every `conversations.json`, `users.json` and `projects.json` at any depth, and joins them: give the export folder only, never a folder that holds other inputs. |
| `--chatgpt-export PATH` | ChatGPT data export (personal or Edu account): a ZIP file or the unpacked folder. One account for each path. A folder of ZIPs does not work. |
| `--claude-api-dump DIR` | A folder written by `fetch-claude` |
| `--device-bundles DIR` | A folder of collector bundles (`*.tar.gz`) |
| `--fetch-claude DIR` | Claude Enterprise in one command: fetch the Compliance API into `DIR`, then scan `DIR` with no network. `DIR` must be new or empty and outside the report folder. It stays. |
| `--since-days N` | With `--fetch-claude`: only conversations and sessions created in the last N days |
| `--max-chats N` | With `--fetch-claude`: stop after N conversations |
| `--no-sessions` | With `--fetch-claude`: skip Claude Code and Cowork session transcripts |
| `--out DIR` | The report folder. Default: `agen-scan-report` in the current folder. |
| `--model on\|off` | The local model. Default `on`: the scan stops with exit 2 when it is not installed. `off`: the rules only; six categories show "Not scanned". |
| `--model-dir DIR` | Load the local model from this folder (same hash check). Turns the model on. Not with `--model off`. |
| `--pseudonymize-users` | Replace user names with pseudonyms that are stable inside one run. Inputs show as `<source>: input 1`, `input 2`, with no file name. |
| `--isolate` | Run the scan with no network at the OS level too: Linux `unshare -rn`, macOS `sandbox-exec`. See [safety.md](safety.md#os-isolation---isolate). |
| `--no-open` | Do not open `report.html` at the end. It opens only after exit 0, in an interactive terminal, when `CI` is not set. |
| `--forensic` | Also write `forensic/` pages with prompt text and unmasked secrets. Not with `--pseudonymize-users`. See [output.md](output.md#forensic-lab). |

The scan prints one line for each input it read, the local model line, a
progress line every 2,000 user messages and the files it wrote, all on stderr.
The last line, the finding counts (`N findings: …`), goes to stdout. A script
can read stdout for the counts and keep stderr as the log.

Removed in 1.0: `--llm`, `--llm-max`, `--ollama-url` and `--model NAME` stop
with exit 2 and a message. `AGEN_SCAN_MODEL` and `OLLAMA_URL` give a warning.

### agen-scan fetch-export

**Experimental.** Get the ZIP parts of the Claude export from a download
manifest: a JSON file with a `data_files` list, one link for each part. The Claude help page
(last checked 2026-12-13) does not describe this file, and the scan does not
need it: you can always download every part from the email link by hand. Use
`fetch-export` when you have such a file.

It needs a desktop browser that is signed in to claude.ai as the Primary Owner.
It opens each link in that browser and moves each file from the downloads
folder when it arrives. It does not run in the image.

```sh
agen-scan fetch-export MANIFEST.json --out ./input/export
```

| Flag | Meaning |
|---|---|
| `--out DIR` | Folder for the ZIP parts. It will hold prompt text. Required. |
| `--downloads-dir DIR` | Where the browser saves files. Default: `~/Downloads`. |
| `--wait SECONDS` | Stop when no new download arrives for this long. Default: 120. |
| `--no-browser` | Do not open the browser; try a direct download only. The links need a browser login, so this usually fails. |

- It accepts `https://claude.ai` links only.
- A link can work only once. One dead link does not stop the other parts.
- A part that is already in `--out` is skipped: run the same command again to
  get the parts that failed.
- Exit 0: all parts are there. Exit 3: one or more parts failed. Exit 2: the
  manifest cannot be read, or a usage error.

### agen-scan fetch-claude

Read the Claude Enterprise Compliance API into a local folder (the API dump
folder). The key comes from `ANTHROPIC_COMPLIANCE_ACCESS_KEY` only.

```sh
agen-scan fetch-claude --out ./input/claude-api --since-days 90
agen-scan scan --claude-api-dump ./input/claude-api --out ./report
```

| Flag | Meaning |
|---|---|
| `--out DIR` | The API dump folder. Must be new or empty. It will hold prompt text. Required. |
| `--since-days N` | Only conversations and sessions created in the last N days (1 or more). Without it: the full history. |
| `--max-chats N` | Stop after N conversations (1 or more). Use 50 for a trial fetch. |
| `--no-sessions` | Skip Claude Code and Cowork session transcripts |

- It talks to `api.anthropic.com` only. It sends `x-api-key` and
  `anthropic-version`. It does not follow a redirect.
- The Compliance API docs give a rate limit of 600 requests a minute for each
  parent organization, shared by all keys and all compliance endpoints. A
  full-history fetch of 30,000 conversations takes 50 minutes or more, and it
  slows the organization's other compliance tools while it runs.
- Windows PowerShell 5.1 has no `Read-Host -MaskInput`. Set the key with
  `$env:ANTHROPIC_COMPLIANCE_ACCESS_KEY = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString "Key")).Password`.
- While the container runs, a user who can run `docker inspect` can see the
  key. Revoke the key when you no longer need it.
- On 429 it waits for `retry-after` (at most 120 seconds). It retries 500 only
  with `x-should-retry: true`, and 502, 503, 504 and 529 with a back-off of 1 to
  60 seconds. Other errors stop it.
- It reads the list of conversations, then the messages of each conversation:
  about one request for each conversation, plus list pages and sessions. The
  time grows with the number of conversations.
- Deleted conversations are skipped and counted in `manifest.json`
  (`chats_deleted`).
- Without read access to the user list, the user list fails as a `note:`
  line, the fetch goes on, and the report shows user IDs in place of emails.
- When a part cannot be read (the user list, the sessions), or it stops at
  `--max-chats`, it prints a `note:` line. The report shows the gap under
  "The input has limits".
- The folder gets mode 0700 and each file mode 0600.
- It prints `fetched N chats and M sessions into DIR (R requests)`.
- Use a Compliance Access Key from claude.ai. A Claude Console Admin API key
  reaches only the Activity Feed, so the fetch fails.
- It reads chats and their messages, the user list, and local sessions
  (Claude Code and Cowork on users' computers). It does not read projects or
  remote (cloud) sessions.
- Exit 0: done. Exit 3: a fetch error, for example `error: HTTP 401: <message> (request-id <id>)`.
  Exit 2: a usage error (no key, a folder that is not empty, a limit under 1)
  or a write error. Ctrl-C (130) prints `interrupted: DIR holds a partial fetch. Fetch again into a new folder.`
- `scan --fetch-claude DIR` does the same fetch, then scans `DIR`. Its fetch
  errors give exit 2, and no report. When a step after the fetch fails, the
  folder stays: scan it again with `--claude-api-dump DIR`.

### agen-scan inspect

Print the shape of a Claude export: file names, key names, types, counts and
some values. Before you attach the output to a bug report, reproduce with
synthetic data if you can, or redact names and values in the whole output. It reads a
Claude export only, not a ChatGPT export, an API dump folder or bundles. An
input it cannot read gives exit 2.

```sh
agen-scan inspect ./input/export          # or ./input/export.zip
docker run --rm --network none -v "$PWD/input:/input:ro" frontegg/agen-scan:1.0.0-rc1 inspect /input/export
```

### The ./agen-scan wrapper

From a clone on macOS or Linux, one command goes from the manifest to the
report:

```sh
./agen-scan MANIFEST.json --model off --pseudonymize-users
```

It runs `fetch-export` into `./input/export`, then `scan` into
`./agen-scan-report`. Extra flags go to `scan`. Both folders are next to the
wrapper, not in the current folder; `AGEN_SCAN_INPUT` and `AGEN_SCAN_REPORT`
change them. It uses `AGEN_SCAN_PYTHON` (default `python3`, 3.11 or later). If
a part fails, `fetch-export` exits 3 and the wrapper stops before the scan: run
it again.

## Device collector

| | `collector/collect.sh` (macOS, Linux) | `collector/collect.ps1` (Windows, Experimental) |
|---|---|---|
| Output folder | `--out DIR` (required) | `-Out DIR` (required) |
| Age | `--days N` (default 30) | `-Days N` (default 30) |
| Size cap | `--max-mb N` (default 200), half for each source | `-MaxMb N` (default 200), one shared cap |
| Every user | Run as root | `-AllUsers`, as SYSTEM or an administrator |
| Upload | `--upload-url URL` (HTTPS PUT, then the local copy is deleted) | None |
| MCP server inventory | Yes, when a safe `python3` is there | No |

- It copies files changed in the last N days, newest first, from
  `~/.claude/projects/**/*.jsonl` and `~/.codex/sessions/**/rollout-*.jsonl`.
- The MCP inventory writes server names, the scheme and host of a URL, the
  command name, flag names and the package name. It never writes an env value,
  a header value, a URL path or query, or an argument value. The scanner cuts
  the same fields again. On macOS without the developer tools it is skipped
  (`mcp inventory: skipped: no python3`).
- It writes with umask 077. An unknown option gives exit 2.
- A bundle that reached the size cap says so. The report shows it as a limit.
- `--upload-url` is a bearer credential on the command line: process lists and
  MDM logs can see it. Use a short-lived URL that can only write. The script
  sends every bundle of the run to the same URL and deletes each local copy
  after a good upload. So give one URL for each bundle: run as the user, not as
  root. As root (every home), use `--out` and copy the bundles.
- A user with no `~/.claude/projects` and no `~/.codex/sessions` gets no bundle
  and no output. The exit code is still 0. A user who has one of the folders
  but no file changed in the last N days gets a bundle with 0 files.
- When an upload fails, `curl` prints its error and the script stops with
  `curl`'s exit code (for example 7), so the MDM shows a failure. The bundle
  stays in `--out`, and users after it in the same run get no bundle. Make a
  new URL and run again.
- The paths are fixed: `CLAUDE_CONFIG_DIR` and `CODEX_HOME` are not followed.
- It copies only from a fixed allowlist of paths. As root it follows symlinks in
  a user's home: a `~/.claude` or `~/.codex` that is a symlink is read where it
  points, with root's access. It still copies only `*.jsonl` transcript files.
  As root on Linux, `/root` is not collected (only `/Users/*` and `/home/*`).
- macOS and Linux: every bundle is mode 0600, and one that root wrote is owned
  by root. Copy it with `sudo` and `chown` it to the user that runs the scan.
- Scan computer: a copied bundle gets the permissions of the folder it goes to.
  Before you copy, limit the folder: on macOS and Linux `install -d -m 700
  input/bundles`; on Windows `icacls input, report /inheritance:r /grant:r`
  for SYSTEM, Administrators and you, with `/T` (README, Device collector
  step 2). Check that `icacls` reports no failed file.
- Windows: `collect.ps1` sets no permissions. A folder that SYSTEM makes under
  `C:\` gets the default permissions, and every local user can read it. Make
  the output folder first with access for SYSTEM and Administrators only
  (`icacls <folder> /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"`).
  The SIDs are SYSTEM and Administrators: they work in every Windows language.
- Output folder as root: make it first, owned by root with mode 0700
  (`sudo install -d -m 700 -o root -g 0 /var/db/agen-scan-bundles`). Never use
  a shared folder such as `/tmp`: another local user can make the folder first
  and read or replace the bundles.
- Windows needs `tar.exe` (Windows 10 1803 or later, Server 2019 or later). It
  prints `wrote <bundle> (N files)`, with no MCP part. It does not check the
  `tar` exit code (for example on a full disk), so a bundle can be missing or
  cut short. Run `tar -tzf <bundle>` on each bundle: on an error, make it again.
- Get the scripts without a clone, pinned to this release, from
  `https://raw.githubusercontent.com/frontegg/agen-scan/v1.0.0rc1/collector/<file>`.
  Deploy `collect.sh` and `mcp_inventory.py` together: without
  `mcp_inventory.py` the MCP inventory is skipped.

SHA-256 of the v1.0.0rc1 scripts (`shasum -a 256 <file>`, or
`Get-FileHash -Algorithm SHA256 <file>`):

| File | SHA-256 |
|---|---|
| `collect.sh` | `1f555c557d32a57050dd334940ec0ac1d4272ad18090f741037b85ed6b883628` |
| `mcp_inventory.py` | `9c39d609b5cd18daaea4cb428bd608c8c572392dfad7d83dcf219ae7be39641f` |
| `collect.ps1` | `59d82a1394bdae659801b321a0148941f79f3ae08b509941dbadefb2e352d13d` |

MDM: Jamf and Intune deploy one script file. Deploy `collect.sh` and
`mcp_inventory.py` together as one package (or have the script download both
pinned files into one folder first). Run it as root (Jamf) or SYSTEM (Intune)
with `--out` on a folder that only the admin can read. Getting the bundles
back from many devices is the admin's job: use the MDM's file collection, or
run it once for each console user (`sudo -u <user> sh collect.sh --out … --upload-url <URL>`)
with one pre-signed URL for each host and user. Then copy the bundles to
`./input/bundles/`, one bundle for each user on each device.

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `ANTHROPIC_COMPLIANCE_ACCESS_KEY` | `fetch-claude`, `scan --fetch-claude`, Compose `fetch` | The Compliance Access Key. Read from the environment only. |
| `AGEN_SCAN_INPUT` | `./agen-scan`, Compose | The input folder. Default: `input` next to the wrapper, or `./input` for Compose. |
| `AGEN_SCAN_REPORT` | `./agen-scan`, Compose | The report folder. Default: `agen-scan-report`. |
| `AGEN_SCAN_PYTHON` | `./agen-scan` | The Python to use. Default `python3`, 3.11 or later. |
| `AGEN_SCAN_IMAGE` | Compose | The image. Set it to `frontegg/agen-scan:1.0.0-rc1` or a digest: a release candidate has no `latest` tag. |
| `AGEN_SCAN_UID`, `AGEN_SCAN_GID` | Compose | The user the containers run as. Default 10001. On Linux set them to `$(id -u)` and `$(id -g)`. |
| `AGEN_SCAN_DEBUG=1` | `scan` | Print the full traceback of an unexpected error. It can hold prompt text: use it on your own computer only. The other commands always print the traceback. |
| `AGEN_SCAN_API_BASE` | `fetch-claude`, `scan --fetch-claude` | **For tests only.** Sends the key to another API host. The hidden flag `--base-url` does the same. Never use either with a real key. See [safety.md](safety.md#test-only-api-host). |
| `CI` | `scan` | When set, the scan does not open the report. |

`docker run` and `agen-scan scan` do not read `AGEN_SCAN_INPUT` or
`AGEN_SCAN_REPORT`: give the paths in the command.

## Exit codes

The exit code tells whether the run is complete. Findings never change it.

| Code | Command | Meaning |
|---|---|---|
| 0 | all | Done. For `scan`: the report is written. |
| 1 | `scan` | Unexpected error: `error: <class> in <module>. This is a bug: …`, with code lines and no error text. Set `AGEN_SCAN_DEBUG=1` for the traceback. |
| 1 | `fetch-claude`, `fetch-export`, `inspect` | Unexpected error: a Python traceback. It can hold paths: remove them before you post it. |
| 2 | `scan` | Usage error (no input, a path that does not exist, a bad option, `--forensic` with `--pseudonymize-users`, a fetch option without `--fetch-claude`), the export format is not known, the local model is missing or changed, out of memory, the report cannot be written, `--isolate` is not available, or the egress guard cannot start. No report. |
| 2 | `scan --fetch-claude` | Any fetch error, before the scan. No report. |
| 2 | `fetch-claude`, `fetch-export`, `inspect` | Usage error, a write error, a manifest that cannot be read, or (`inspect`) an input it cannot read |
| 3 | `fetch-claude` | Fetch error (HTTP status and request ID in the message) |
| 3 | `fetch-export` | One or more parts failed. Run it again. |
| 4 | `scan` | The egress guard blocked a network or process call. No report. Report the line as a bug. Exit 4 wins over the other codes. |
| 130 | all | Ctrl-C. `scan` prints `interrupted: the report is not complete. Run the scan again.` `fetch-export` can print a traceback. |
| 137 | Docker | The container was killed, usually for lack of memory. Give Docker more memory. |

Messages of the local model:

| Case | Exit | Message starts with |
|---|---|---|
| Not installed | 2 | `error: the local model is not installed. Install it with: …` (in a clone: `Install it: see …`). `Or use --model off (the rules only: 6 categories not scanned).` |
| numpy missing or broken | 2 | `error: the local model cannot start: numpy: …` |
| Changed, older or incomplete model folder | 2 | `error: <the file>. Reinstall with …` |
| `--model off --model-dir DIR` | 2 | `error: --model-dir needs the local model. Remove --model off.` |
| No message could be scored | 2 | `error: the local model could not score any message (<error class>). Use --model off.` |
| More than 1% of messages could not be scored | 0 | A warning with the count and the first error class |
| No category passed the quality check | 0 | `local model: no category passed the quality check in this version; scoring skipped.` |

## Docker

### Image tags

The image is on Docker Hub (`frontegg/agen-scan`) and on
`ghcr.io/frontegg/agen-scan`.

| Tag | What it is |
|---|---|
| `1.0.0-rc1` | This release candidate. Published once and never moved. |
| `1.0.0` | The final release, when the local model passes its hand-labelled gate. Published once and never moved. |
| `latest` | The highest final release. A release candidate does not move it, so it does not exist before 1.0.0. |
| `sha-<12 characters>` | An image built from a commit on the main branch, for example `sha-9e717cfc0d86`. Every such image has the local model: `--version` prints an `agenscan-model` line. |

### Pin by digest

A tag can move to a new image; a digest cannot change. Pin by digest in CI and in
regulated use:

```sh
docker pull frontegg/agen-scan:1.0.0-rc1
docker image inspect --format '{{index .RepoDigests 0}}' frontegg/agen-scan:1.0.0-rc1
# frontegg/agen-scan@sha256:<digest>
```

Then [check that digest](#check-the-image), and use
`frontegg/agen-scan@sha256:<digest>` in place of the tag, and
`AGEN_SCAN_IMAGE=frontegg/agen-scan@sha256:<digest>` for Compose.

### Check the image

Every published image has a provenance attestation on both registries. It needs
the GitHub CLI and `gh auth login`. Check the digest that you pin, not only the
tag:

```sh
gh attestation verify oci://docker.io/frontegg/agen-scan@sha256:<digest> --repo frontegg/agen-scan
gh attestation verify oci://ghcr.io/frontegg/agen-scan@sha256:<digest> --repo frontegg/agen-scan
```

Add `--format json` to read the result in a pipeline.

### Image facts

- Base: `python:3.13-alpine`, pinned by digest. Platforms: `linux/amd64` and
  `linux/arm64`. CI runs the fixture scan on amd64 only: arm64 is built, not
  scan-tested.
- Entry point: `python -m agenscan`. User: `scan`, uid 10001.
- It writes only to `/report` (and to `/input` for `fetch-claude`). It works
  with `--read-only` and no tmpfs.
- Size (measured on linux/arm64): about 100 MB to download, about 300 MB on
  disk. It holds the code, numpy and the local model. Wheels come from the
  build only; numpy is pinned by hash.
- The collector scripts are not in the image.

### Offline computer

```sh
docker pull frontegg/agen-scan:1.0.0-rc1
docker save frontegg/agen-scan:1.0.0-rc1 -o agen-scan-1.0.0-rc1.tar
# copy the file to the offline computer, then:
docker load -i agen-scan-1.0.0-rc1.tar
```

To save the image for another architecture, add `--platform linux/amd64` (or
`linux/arm64`) to `docker pull`.

For an install without Docker, download the wheels on a computer with internet, copy the
folder, and install with no index:

```sh
pip download 'agenscan[model]==1.0.0rc1' -d wheels
pip install --no-index --find-links wheels 'agenscan[model]==1.0.0rc1'
```

numpy is a binary wheel for one OS, architecture and Python version. When the
offline computer is different, add
`--platform <tag> --python-version <X.Y> --only-binary=:all:` to `pip download`,
for example `--platform manylinux2014_x86_64 --python-version 3.12`.

### File ownership, SELinux and Podman

- The report files have mode 0600 and belong to the container user. Without
  `--user` on Linux they belong to uid 10001 and you cannot read them. Fix:
  `sudo chown -R "$(id -u):$(id -g)" report`.
- Docker Desktop (macOS, Windows) maps the owner for you: `--user` is optional.
- SELinux (Fedora, RHEL): add `:z` to each volume, for example
  `-v "$PWD/input:/input:ro,z" -v "$PWD/report:/report:z"`.
- Rootless Podman: replace `--user "$(id -u):$(id -g)"` with `--userns=keep-id`.
- Git Bash on Windows: set `MSYS_NO_PATHCONV=1` so that `/input` is not changed
  into a Windows path.

### Docker Compose

From a clone, `docker-compose.yml` has three services. `scan` and `inspect`
have no network. `fetch` has the network and is only for the Compliance API.

```sh
export AGEN_SCAN_IMAGE=frontegg/agen-scan:1.0.0-rc1     # there is no latest tag for a release candidate
export AGEN_SCAN_UID=$(id -u) AGEN_SCAN_GID=$(id -g)   # Linux
mkdir -p input agen-scan-report
docker compose pull scan
docker compose run --rm scan --claude-export /input/export   # the report goes to ./agen-scan-report
docker compose --profile tools run --rm inspect /input/export
```

Compose uses `AGEN_SCAN_IMAGE`. When it is not set, `docker-compose.yml` uses
`frontegg/agen-scan:latest`, which does not exist before 1.0.0:
`docker compose pull` then stops with `manifest unknown`. Set it as above. The report goes to
`./agen-scan-report`. `inspect` is in the `tools` profile and `fetch` in the
`api` profile: name the profile, as in these commands.

Compliance API: each `fetch` run writes to a new folder
`./input/claude-api-<UTC date-time>` and prints it.

```sh
read -rs ANTHROPIC_COMPLIANCE_ACCESS_KEY && export ANTHROPIC_COMPLIANCE_ACCESS_KEY
docker compose --profile api run --rm fetch --since-days 90
#   fetched N chats and M sessions into /input/claude-api-20261206T120000Z (R requests)
unset ANTHROPIC_COMPLIANCE_ACCESS_KEY
docker compose run --rm scan --claude-api-dump /input/claude-api-20261206T120000Z
```

Add `--out /input/NAME` after `fetch` to choose the folder.

## Run in CI

The scan is a batch job: give it the input, gate on the exit code, then gate on
`findings.json`.

A shell step:

```sh
set -e
mkdir -p input report      # a missing folder is made by Docker as root, and --user cannot write to it
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  -v "$PWD/input:/input:ro" -v "$PWD/report:/report" \
  frontegg/agen-scan@sha256:<digest> scan --claude-export /input/export --out /report
# exit 0: the scan is complete. Any other code: the run failed (see Exit codes).
critical=$(jq '[.findings[] | select(.severity == "critical")] | length' report/findings.json)
[ "$critical" -eq 0 ] || { echo "$critical critical findings"; exit 1; }
```

A GitHub Actions job. Run it on a self-hosted runner that you control, never
on a GitHub-hosted runner: the input holds prompt text. The input comes from
your own secure step; never commit an export.

```yaml
jobs:
  agen-scan:
    runs-on: [self-hosted, linux]          # a runner you control: the input holds prompt text
    steps:
      - name: Start with empty folders
        run: rm -rf input report && mkdir -p input report   # never scan or upload an earlier run
      - name: Get the input
        run: ./get-input.sh input            # your own step: put the export in ./input/export
      - name: Scan with no network
        id: scan
        run: |
          docker run --rm --network none --read-only --cap-drop ALL \
            --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
            -v "$PWD/input:/input:ro" -v "$PWD/report:/report" \
            frontegg/agen-scan@sha256:<digest> scan --claude-export /input/export \
            --pseudonymize-users --out /report
      - name: Fail on critical findings
        run: test "$(jq '[.findings[] | select(.severity == "critical")] | length' report/findings.json)" -eq 0
      - name: Keep the counts only
        id: counts
        if: ${{ !cancelled() && steps.scan.outcome == 'success' }}   # only this run's report
        run: |
          jq '{counts: (.findings | group_by(.severity) | map({(.[0].severity): length}) | add)}' report/findings.json > report/counts.json
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        if: ${{ !cancelled() && steps.counts.outcome == 'success' }}   # a fresh counts file of this run only
        with:
          name: agen-scan-counts
          path: report/counts.json
          if-no-files-found: error
          retention-days: 7
```

The job uploads severity counts only, and only when this run's scan succeeded. Empty `input` and `report` folders at the start stop a self-hosted runner from scanning or uploading an earlier run. Everyone with read access to the repository can download an artifact, and `findings.json` keeps conversation IDs, hosts and connector names even with `--pseudonymize-users`. Keep the full report on the runner, or upload it only to storage that only the security team can read. Never upload the input or `forensic/`. Pin each action by commit SHA, as above.

There is no option that fails the scan on a severity: gate on `findings.json`
as above. The risk score is in `.risk.score` and `.risk.level`. The report does not open when
`CI` is set or the terminal is not interactive.
