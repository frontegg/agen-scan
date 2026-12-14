# AgenScan (`agen-scan`)

[![test](https://github.com/frontegg/agen-scan/actions/workflows/test.yml/badge.svg)](https://github.com/frontegg/agen-scan/actions/workflows/test.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/LICENSE)
[![Docker image 1.0.0-rc1](https://img.shields.io/badge/docker-1.0.0--rc1-blue.svg)](https://hub.docker.com/r/frontegg/agen-scan/tags)
[![PyPI](https://img.shields.io/pypi/v/agenscan?include_prereleases&label=pypi)](https://pypi.org/project/agenscan/)

**Find the secrets, passwords, personal data and confidential documents that
your company pasted into Claude and ChatGPT. On your own computer. No network
in the scan. No AI service. One HTML report.**

- **100% local scan.** The scan runs in Docker with `--network none`: no byte leaves the computer while it reads your data.
- **No LLM.** Open rules and a small local model on one CPU core. No AI service sees a prompt.
- **One report for the CISO.** A risk score, the secrets to rotate, the users,
  the connectors, the tools and the MCP servers, and an action plan.

## Try it now (about 2 minutes)

This demo only shows you what the report looks like. It scans a small
synthetic export, with no real data. The value is in your own data: after the
demo, go to [Quick start](#quick-start). You need only Docker (running).

**macOS and Linux:**

```sh
mkdir -p agen-scan-demo/demo agen-scan-demo/report && cd agen-scan-demo
curl -fsSL -o demo/claude-export.zip https://github.com/frontegg/agen-scan/releases/download/v1.0.0rc1/claude-export.zip
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/input:ro" -v "$PWD/report:/report" \
  frontegg/agen-scan:1.0.0-rc1 scan --claude-export /input/claude-export.zip --out /report
```

**Windows (PowerShell):**

```powershell
mkdir -Force agen-scan-demo/demo, agen-scan-demo/report; cd agen-scan-demo
Invoke-WebRequest -OutFile demo/claude-export.zip https://github.com/frontegg/agen-scan/releases/download/v1.0.0rc1/claude-export.zip
docker run --rm --network none --read-only --cap-drop ALL `
  --security-opt no-new-privileges `
  -v "${PWD}/demo:/input:ro" -v "${PWD}/report:/report" `
  frontegg/agen-scan:1.0.0-rc1 scan --claude-export /input/claude-export.zip --out /report
```

The downloads (this file and, on the first run, the Docker image) are the only
network steps. The scan itself runs with `--network none`. The file is the
output of `python3 -m tests.synthetic --out demo`, attached to the release.

The last lines of the output (the counts can differ):

```text
read claude_export: claude-export.zip: 162 records, 40 conversations, 0 unrecognized items
wrote /report/findings.json
wrote /report/report.md
wrote /report/report.html
46 findings: 13 critical, 7 high, 25 medium, 1 low
```

`0 unrecognized items` means the whole input was read. Open `report/report.html`.

**Now scan your own data.** The demo findings are planted. Your report shows
the real secrets, personal data, users and tools of your organization:
[Quick start](#quick-start), then [Pick your data source](#pick-your-data-source).

## What you get

![The top of report.html for the synthetic demo export: severity counts, totals, risk score 58 of 100 and its drivers, and the first action](https://github.com/frontegg/agen-scan/raw/v1.0.0rc1/docs/images/report.png)
*The report of the synthetic demo above. No real data.*

| Section | What you see |
|---|---|
| Risk score | A score of 0–100, its drivers, and the first actions to take |
| Findings | Each secret, personal-data and confidential finding, by severity, category and month |
| Exposed secrets to rotate | The exposed keys and tokens, critical first, masked |
| Users | The users with the most risk, and the findings of each user |
| Conversations | Each conversation with findings: its user, and each finding masked |
| Connectors and internet hosts | The connectors, the most used tools, and the internet hosts in the tool calls |
| MCP servers on devices | The MCP servers on each device: the name, and the host or the command and package (never env or header values) |
| Remediation plan | The steps to fix each risk, in order |
| Coverage | The inputs and parsers that ran, and the limits of this scan |

**How it works:**

- **Inputs:** the Claude export, the Compliance API (Claude Enterprise), ChatGPT
  exports, and Claude Code and Codex transcripts from each device.
- **Detection:** open rules, plus a small local model on one CPU core. No AI
  service sees the data.
- **Output:** a CISO dashboard with a risk score, an action plan and a link
  from each count to the findings behind it.
- **Offline:** `docker run --network none` is the guarantee. The egress guard
  also stops the scan if Python code tries a network or process call (exit 4).

**1.0.0-rc1 is a release candidate** (PyPI `1.0.0rc1`, image tag `1.0.0-rc1`,
git tag `v1.0.0rc1`). The final 1.0.0 follows when the local model passes its
hand-labelled gate. The CLI flags, exit codes and `findings.json` schema
(`schema_version: 2`) are stable: see the [stability promise](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/CHANGELOG.md#stability).

## Contents

- [Try it now (about 2 minutes)](#try-it-now-about-2-minutes): see the report on demo data
- [What you get](#what-you-get)
- [Quick start](#quick-start)
- [Pick your data source](#pick-your-data-source): [Claude export](#claude-export), [Compliance API](#compliance-api), [ChatGPT export](#chatgpt-export), [Device collector](#device-collector)
- [Combine sources](#combine-sources)
- [Read the report](#read-the-report)
- [Clean up after the scan](#clean-up-after-the-scan)
- [Install without Docker](#install-without-docker)
- [When it fails](#when-it-fails)
- [Safety in short](#safety-in-short)
- [Documentation and support](#documentation-and-support)

## Quick start

**1. Define this function once** in your shell. All scan commands below use it.

```sh
# bash or zsh (macOS, Linux)
agen_scan_docker() {
  docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
    -v "$PWD/input:/input:ro" -v "$PWD/report:/report" \
    frontegg/agen-scan:1.0.0-rc1 "$@"
}
```

```powershell
# PowerShell (Windows)
function agen_scan_docker {
  docker run --rm --network none --read-only --cap-drop ALL `
    --security-opt no-new-privileges `
    -v "${PWD}/input:/input:ro" -v "${PWD}/report:/report" `
    frontegg/agen-scan:1.0.0-rc1 @args
}
```

**2. Make a new empty folder for the scan**, `cd` into it, make the folders below and put the data of your source in `./input` (see [Pick your data source](#pick-your-data-source)):

```sh
mkdir -p input report          # PowerShell: mkdir -Force input, report
```

**3. Scan.** Give the input flag of your source. Paths start with `/input/`. For another source, use step 3 of its section below:

```sh
agen_scan_docker scan --claude-export /input/export --out /report
```

Then open `report/report.html`. Exit code 0 means the report is written.
Findings do not change the exit code: [Read the report](#read-the-report).

- Keep `input` and `report` out of a synced folder (iCloud, OneDrive,
  Dropbox): the input holds prompt text.
- Docker Desktop: give it 6 GB of memory or more. The image is multi-arch
  (amd64 and arm64, so Apple Silicon works). CI runs the scan test on amd64 only.
- For CI or a regulated run, pin the digest, not the tag: [Pin by digest](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/reference.md#pin-by-digest).

## Pick your data source

| Source | Plan | Who gets the data | Scan flag | Covers |
|---|---|---|---|---|
| [Claude export](#claude-export) | Team, Enterprise | Primary Owner | `--claude-export` | Conversations, attached file text, project instructions and documents. No Claude Code. |
| [Compliance API](#compliance-api) | Enterprise, Claude Platform | An Owner makes a key | `--claude-api-dump` | Conversations, and Claude Code and Cowork sessions that ran on users' computers. No projects, no cloud sessions. Not with the export: see [Combine sources](#combine-sources). |
| [ChatGPT export](#chatgpt-export) | ChatGPT personal, some Edu | Each user | `--chatgpt-export` | The conversations of one account |
| [Device collector](#device-collector) | Any | Admin (MDM or by hand) | `--device-bundles` | Claude Code and Codex transcripts on each device |

### Claude export

**Step 1: get the data.** The Primary Owner does this (on Enterprise, also a
custom role with the Privacy permission "Can manage").

1. In claude.ai, go to **Organization settings > Data and privacy**.
2. Select **Export Data**.
3. Wait for the email. The link expires 24 hours after it is made, can work
   only once, and needs you to be signed in.

A large export comes in more than one ZIP part. Items deleted before the
export are not in it. Source, checked 2026-12-13: [Export your organization's data](https://support.claude.com/en/articles/13346720-export-your-organization-s-data).

**Step 2: put it in ./input.** Save every ZIP part in `./input/export/`
(`mkdir -p input/export report`). Do not unzip the parts. An older single-ZIP
export goes in `./input/export.zip`: scan it with `--claude-export /input/export.zip`.

The scan reads every ZIP below the folder you give. So give `/input/export`,
never `/input`.

**Step 3: scan.**

```sh
agen_scan_docker scan --claude-export /input/export --out /report
```

### Compliance API

**Step 1: get a key.** The Primary Owner turns on the Compliance API once.
Then an Owner makes a Compliance Access Key in claude.ai, at **Organization settings > API >
Create key** (with Centralized Management: admin.claude.com > API keys).

- Give the key `read:compliance_user_data` (chats, sessions and the user list)
  and `read:compliance_org_data` (organizations). It does not need
  `read:compliance_activities` (Activity Feed). `--no-sessions` skips the session calls; the key stays the same. Without the user list, the report shows user IDs.
- The API can cover several organizations under a parent. Do not also scan an
  export of an organization the key covers.
- Use a Compliance Access Key from claude.ai. A Claude Console Admin API key
  reaches only the Activity Feed, so the fetch fails.

Sources, checked 2026-12-13: [Access the Compliance API](https://support.claude.com/en/articles/13015708-access-the-compliance-api), [Compliance API docs](https://platform.claude.com/docs/en/manage-claude/compliance-api).

**Step 2: fetch into ./input.** This step needs the internet. It talks to
`api.anthropic.com` only. Type the key so it stays out of your shell history:

```sh
mkdir -p input report
read -rs ANTHROPIC_COMPLIANCE_ACCESS_KEY && export ANTHROPIC_COMPLIANCE_ACCESS_KEY   # paste, then Enter
docker run --rm -e ANTHROPIC_COMPLIANCE_ACCESS_KEY --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  -v "$PWD/input:/input" \
  frontegg/agen-scan:1.0.0-rc1 fetch-claude --out /input/claude-api --since-days 90
unset ANTHROPIC_COMPLIANCE_ACCESS_KEY
```

```powershell
# PowerShell 7
mkdir -Force input, report
$env:ANTHROPIC_COMPLIANCE_ACCESS_KEY = Read-Host -MaskInput 'Key'
docker run --rm -e ANTHROPIC_COMPLIANCE_ACCESS_KEY --read-only --cap-drop ALL `
  --security-opt no-new-privileges `
  -v "${PWD}/input:/input" `
  frontegg/agen-scan:1.0.0-rc1 fetch-claude --out /input/claude-api --since-days 90
Remove-Item Env:ANTHROPIC_COMPLIANCE_ACCESS_KEY
```

Windows PowerShell 5.1 has no `-MaskInput`: [set the key](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/reference.md#agen-scan-fetch-claude).

It ends with `fetched N chats and M sessions into /input/claude-api (R requests)`.
Read the `note:` lines above it: they say what could not be read.

- **Try first:** add `--max-chats 50`. A fetch cannot resume.
- **Rate limit:** 600 requests a minute for the whole parent organization,
  shared with your other compliance tools. The fetch makes about one request
  for each conversation, so 30,000 conversations take 50 minutes or more.
- `--since-days N` filters on creation time: it takes items created in the
  last N days. A conversation created before that is skipped, even with new
  prompts. Without it: the full history.
- The output folder must be new or empty. It holds prompt text in plain text.
- A fetch error exits 3, for example `error: HTTP 401: … (request-id …)`.

**Step 3: scan.**

```sh
agen_scan_docker scan --claude-api-dump /input/claude-api --out /report
```

Every fetch flag and retry rule: [fetch-claude](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/reference.md#agen-scan-fetch-claude).

### ChatGPT export

**Step 1: get the data.** Each user does this for their own account.

1. In ChatGPT, go to **Settings > Data controls > Export data**.
2. Select **Export**, then **Confirm export**.
3. Wait for the email (up to 7 days). The link expires 24 hours after it arrives.

Business, Enterprise and Healthcare workspaces cannot export. Source, checked
2026-12-13: [Exporting your ChatGPT history and data](https://help.openai.com/en/articles/7260999-exporting-your-chatgpt-history-and-data).

**Step 2: put it in ./input.** Ask each user to put the ZIP in a share that
only you can read, not in an email. Save one ZIP for each account as
`./input/chatgpt/<name>.zip` (`mkdir -p input/chatgpt report`).

**Step 3: scan.** Give `--chatgpt-export` once for each ZIP. A folder of ZIPs
does not work. Put at least one ZIP in `input/chatgpt` first (zsh stops with
`no matches found`).

```sh
# bash or zsh
args=(); for z in input/chatgpt/*.zip; do args+=(--chatgpt-export "/input/chatgpt/${z##*/}"); done
agen_scan_docker scan "${args[@]}" --out /report
```

```powershell
# PowerShell
$flags = Get-ChildItem input/chatgpt/*.zip | ForEach-Object { '--chatgpt-export'; "/input/chatgpt/$($_.Name)" }
agen_scan_docker scan @flags --out /report
```

### Device collector

The collector copies Claude Code (`~/.claude/projects`) and Codex
(`~/.codex/sessions`) transcripts from each device into one bundle for each
user. As root it reads every user under `/Users` and `/home`. It does not collect
Cursor, Copilot or Gemini CLI transcripts, or `CLAUDE_CONFIG_DIR` and `CODEX_HOME`
paths. On macOS and Linux, when it finds `python3`, it also writes an MCP server
inventory (names and hosts, never env or header values); else it prints
`mcp inventory: skipped: no python3`. It copies only from a fixed allowlist of
paths, never a credential file. As root it follows symlinks in a user's home;
see the [limits](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/reference.md#device-collector). A transcript can still hold a secret that a user pasted or a tool printed: the scan finds those.

**Step 1: run it on each device** (as root, for every user). Get the scripts pinned to this release
and check them against the SHA-256 values in [Device collector](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/reference.md#device-collector).
The script and its hash come from the same repo and tag, so the check catches a corrupt download, not a compromised repo.

```sh
curl -fsSLO https://raw.githubusercontent.com/frontegg/agen-scan/v1.0.0rc1/collector/collect.sh
curl -fsSLO https://raw.githubusercontent.com/frontegg/agen-scan/v1.0.0rc1/collector/mcp_inventory.py
shasum -a 256 collect.sh mcp_inventory.py         # Linux: sha256sum collect.sh mcp_inventory.py
BUNDLES=/var/db/agen-scan-bundles                 # Linux: /var/lib/agen-scan-bundles
sudo install -d -m 700 -o root -g 0 "$BUNDLES"    # root-only: no other user can read or replace bundles
sudo sh collect.sh --out "$BUNDLES" --days 30
```

Each user with data gets `agen-scan-<host>-<user>-<UTC time>.tar.gz`. The script prints `wrote <bundle> (N files, mcp inventory: collected)`
on macOS and Linux, and `wrote <bundle> (N files)` on Windows. The Windows script does not check the `tar` exit code: run `tar -tzf <bundle>` on each bundle, and make a new one if it prints an error. For your own user only, without root: `sh collect.sh --out "$HOME/agen-scan-bundles" --days 30`.

Windows (PowerShell as administrator; the script sets no permissions, so make
the folder first for SYSTEM and Administrators only):

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/frontegg/agen-scan/v1.0.0rc1/collector/collect.ps1 -OutFile collect.ps1 -UseBasicParsing
Get-FileHash -Algorithm SHA256 collect.ps1         # compare with reference.md
$BUNDLES = 'C:\ProgramData\agen-scan-bundles'
New-Item -ItemType Directory -Force $BUNDLES | Out-Null
icacls $BUNDLES /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
powershell -ExecutionPolicy Bypass -File .\collect.ps1 -Out $BUNDLES -Days 30 -AllUsers
```

**Step 2: put the bundles in ./input.** Bundles are mode 0600 and owned by
root, so copy as root and take ownership. From many devices, move them by hand
(`sudo scp` or a USB drive, keep mode 0600) or with the MDM, uploads and every
option: [Device collector](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/reference.md#device-collector).
On the scan computer (own-user run: `BUNDLES=$HOME/agen-scan-bundles`, no `sudo`):

```sh
BUNDLES=/var/db/agen-scan-bundles   # Linux: /var/lib/agen-scan-bundles
mkdir -p input report && install -d -m 700 input/bundles   # only you can open the folder
test -z "$(ls -A input/bundles)" &&   # start with an empty folder: no bundle of an earlier copy
  test -z "$(sudo find "$BUNDLES" -type f -name '*.tar.gz' | sed 's#.*/##' | sort | uniq -d)" &&   # no two bundles with one name
  sudo find "$BUNDLES" -type f -name '*.tar.gz' -exec sh -c 'cp "$@" input/bundles/' sh {} + &&   # every subfolder; stops on a failed copy
  sudo chown "$(id -u):$(id -g)" input/bundles/*.tar.gz   # fails when no bundle was copied
```

```powershell
# PowerShell as administrator
$BUNDLES = 'C:\ProgramData\agen-scan-bundles'
mkdir -Force input/bundles, report | Out-Null
# input and report (and all in them): SYSTEM, Administrators and you only. Check that icacls fails no file.
icacls input, report /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "${env:USERDOMAIN}\${env:USERNAME}:(OI)(CI)F" /T
if (Get-ChildItem input/bundles -Force) { throw 'input/bundles is not empty: empty it first' }
$b = @(Get-ChildItem $BUNDLES -Recurse -File -Force -ErrorAction Stop | Where-Object Name -cmatch '\.tar\.gz$')   # every subfolder; the collector's lowercase .tar.gz name, which the scan reads
if (-not $b) { throw 'no bundle found' }
if ($b | Group-Object Name | Where-Object Count -gt 1) { throw 'two bundles have the same name' }
$b | Copy-Item -Destination input/bundles/ -ErrorAction Stop   # stops on a failed copy
```

Keep one bundle for each user on each device: the scan counts every bundle, also an old one in a subfolder. The scan reads only the top level of `input/bundles`, so the copy puts every bundle there. If the copy stops or prints an error, do not scan: fix it, empty `input/bundles` and copy again.

**Step 3: scan.**

```sh
agen_scan_docker scan --device-bundles /input/bundles --out /report
```

## Combine sources

One scan can read more than one source. `"${args[@]}"` and `@flags` come from the [ChatGPT loop](#chatgpt-export):

```sh
agen_scan_docker scan --claude-export /input/export "${args[@]}" \
  --device-bundles /input/bundles --pseudonymize-users --out /report
```

```powershell
agen_scan_docker scan --claude-export /input/export @flags --device-bundles /input/bundles --pseudonymize-users --out /report
```

The scan does not remove duplicates. These rules keep the counts true:

- One Claude organization: the export **or** the Compliance API, not both.
- Compliance API plus device bundles: fetch with `--no-sessions`, so the
  bundles give the Claude Code sessions.
- A device-bundle user is `<os-user>@<host>`, never an email. So one person
  shows as two users when you combine bundles with another source.

`--pseudonymize-users` replaces user names and emails with pseudonyms.
Conversation IDs, connector names and internet hosts stay, so the report is not
anonymous: see [what stays](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/output.md#output-files).

## Read the report

| File | Prompt text? | Personal data? | Use |
|---|---|---|---|
| `report.html` | No | User names or emails, conversation IDs, connector names, hosts | The CISO dashboard, for the security team |
| `report.md` | No | No: counts, categories, risk score and plan only | A ticket or an email |
| `findings.json` | No | Same as `report.html` | Other tools: counts, masks, keyed hashes |
| `forensic/` (only with `--forensic`) | **Yes**, and unmasked secrets | Yes | Check one finding. Never share it. |

A matched value never goes into the report. It shows a mask, for example
`ab******yz (len 40)`. A mask keeps the first 2 and last 2 characters, so a
9-digit ID shows 4 digits. Every count is a link to the findings behind it. The
report has no script and makes no external request.

Complete coverage = all parts of a multi-part Claude export are in `input/export` (the scan reads only the parts it finds), exit 0, `0 unrecognized items` on every `read` line, no `note:` lines from
the fetch or the readers, and no "The input has limits" items other than the expected ones for
device bundles (`the bundle covers the last N days only.`, and `MCP inventory skipped: windows.` or
`MCP inventory skipped: no python3.` for a Windows or no-python3 bundle). How to check: [the result](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/output.md#check-that-the-result-is-right), [the scan stays offline](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/safety.md#check-that-the-scan-stays-on-this-computer).

Each part of the report, the 10 categories and the risk score: [docs/output.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/output.md).

## Clean up after the scan

The input holds prompt text. Delete it when the report is done. Run this in the dedicated scan folder of [Quick start](#quick-start), so it removes only files made for this scan:

```sh
rm -rf input demo report/forensic    # run from the folder that holds input/
# Device collector only, on each device and the scan computer. Default BUNDLES: /var/db/agen-scan-bundles,
# Linux /var/lib/agen-scan-bundles, own user $HOME/agen-scan-bundles (then no sudo)
if [ -n "$BUNDLES" ]; then sudo rm -rf "$BUNDLES"; fi
```

```powershell
# PowerShell as administrator, from the folder that holds input\
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue input, demo, report\forensic
if ($BUNDLES) { Remove-Item -Recurse -Force $BUNDLES }    # device collector only
```

Revoke the Compliance API key, delete the users' ChatGPT ZIPs from the share,
and keep `report/` only as long as your policy allows.

## Install without Docker

Python 3.11 or later.

```sh
pipx install 'agenscan[model]==1.0.0rc1'
agen-scan --version       # agen-scan 1.0.0rc1, then agenscan-model 1.0.0rc1 (manifest f27de70fb643)
agen-scan scan --claude-export ./input/export --out ./report
```

- Local commands use local paths (`./input/...`), not `/input/...`.
- Rules only, no numpy: `pipx install agenscan==1.0.0rc1` and `--model off` (6 categories not scanned).
- macOS `/usr/bin/python3` is 3.9: install a newer Python. Windows: use Docker or WSL2.
- In a terminal, the scan opens `report.html` at the end. `--no-open` stops that.
- The image and `agenscan[model]` hold the local model. A clone has none: scan with `--model off`,
  or see [Local model from a clone](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/development.md#local-model-from-a-clone).

## When it fails

| You see | Do this |
|---|---|
| `Cannot connect to the Docker daemon` | Start Docker Desktop or the Docker service |
| `<path>: not a folder and not a ZIP file` (exit 2) | The path is wrong. In Docker, paths start with `/input/`. |
| `<path>: conversations.json not found. …` (exit 2) | Wrong or empty folder, or not that kind of export. For ChatGPT, give each ZIP with its own flag. |
| `Permission denied` on `report` or `input/bundles` (Linux) | `sudo chown -R "$(id -u):$(id -g)" report input` |
| `error: HTTP 401` or `HTTP 403` (`fetch-claude` exit 3) | Use a Compliance Access Key from claude.ai with read access to chats. Give the `request-id` to Anthropic support. |
| Exit 137, or `error: out of memory …` | Give Docker 6 GB or more, or scan fewer inputs at a time |
| `… The export format is not known` (exit 2) | Run `agen_scan_docker inspect /input/export` and attach its output to an issue, after you redact names and values. `inspect` reads a Claude export only. For ChatGPT, attach the error line and the `unzip -l` file names. |
| `error: <class> in <module>. This is a bug: …` (exit 1) | Report it with that line and `--version`. |
| `error: <event> from <module> was blocked during the scan.` (exit 4) | Report it with that line. `--model off` scans with the rules only. |

Every symptom: [docs/troubleshooting.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/troubleshooting.md). Every exit code: [Exit codes](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/reference.md#exit-codes).

## Safety in short

- The scan needs no network: `--network none`, airplane mode, or `--isolate`
  (Linux, macOS).
- The egress guard blocks network and process calls from Python code. It is not
  a barrier against native code:
  [docs/safety.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/safety.md).
- `fetch-claude` uses the network, before the scan and without the guard.
- The local model is pinned by hash and never downloads a file.

Check where the image came from, then run it by digest (`gh` needs
`gh auth login`):

```sh
docker pull frontegg/agen-scan:1.0.0-rc1
docker image inspect --format '{{index .RepoDigests 0}}' frontegg/agen-scan:1.0.0-rc1
gh attestation verify oci://docker.io/frontegg/agen-scan@sha256:<digest> --repo frontegg/agen-scan
```

Then use `frontegg/agen-scan@sha256:<digest>` in place of the tag: [Check the image](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/reference.md#check-the-image).

## Documentation and support

| Page | What it holds |
|---|---|
| [reference.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/reference.md) | Every command, flag, variable and exit code; the collector; Docker, Compose and CI |
| [output.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/output.md) | The report, the 10 categories, the risk score, the forensic lab |
| [safety.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/safety.md) | The egress guard, `--isolate`, masks, how to check a scan |
| [troubleshooting.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/troubleshooting.md) | Symptoms, fixes, bug report checklist |
| [development.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/development.md) | Layout, tests, image build, release checklist |
| [CHANGELOG.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/CHANGELOG.md) | Versions and the stability promise |

- **Bugs and questions:** [GitHub Issues](https://github.com/frontegg/agen-scan/issues).
  The Bug report form needs `--version`, the command line, and the exit code
  and error lines: [Report a bug](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/docs/troubleshooting.md#report-a-bug).
  Never attach prompt text, an export or `forensic/`.
- **Security issues:** no public issue. See
  [SECURITY.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/SECURITY.md).
- **Contributing:** [CONTRIBUTING.md](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/CONTRIBUTING.md)
  and the [Code of Conduct](https://github.com/frontegg/agen-scan/blob/v1.0.0rc1/CODE_OF_CONDUCT.md).
- Maintained by Frontegg (Agen.co). Free tool, best-effort support.
- License: Apache-2.0. The model weights are a fine-tuned copy of
  potion-base-8M (MIT), trained with CUAD (CC BY 4.0): see
  `packaging/agenscan-model/NOTICE`.
