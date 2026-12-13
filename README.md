# AgenScan (`agen-scan`)

A local risk assessment of how an organization uses AI assistants, by Agen.co.

The admin runs it on a machine that the organization owns. It reads the
prompts, files and tool calls that employees and their assistants sent to
Claude or ChatGPT. It finds secrets, personal data, financial data and other confidential
material. It shows which connectors and internet hosts the assistants called.
It writes a CISO dashboard with a risk score, an action plan and drill-downs.

**The scan runs on this machine.** Detection uses open rules and an optional
local model: a small classifier (about 30 MB) that runs with numpy on one CPU
core. No AI service sees the data. During a scan, a guard in the scan process
blocks network and process calls from Python code and stops the scan (exit 4).
[Safety design](#safety-design) tells what the guard does not cover and how to
check a scan yourself.

> **Status: 1.0.0 in development; tag v0.1.0 = the Ollama release.**
> Licence: Apache-2.0.
> Read [What is tested](#what-is-tested) before you rely on a result.

## Contents

- [What you get](#what-you-get)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Ways to get the data](#ways-to-get-the-data)
- [Quick start](#quick-start)
- [Local model](#local-model)
- [Options](#options)
- [The report](#the-report)
- [Forensic lab](#forensic-lab)
- [What it detects](#what-it-detects)
- [The risk score](#the-risk-score)
- [Safety design](#safety-design)
- [Repository layout](#repository-layout)
- [Development](#development)
- [What is tested](#what-is-tested)
- [Troubleshooting](#troubleshooting)
- [Upgrade from 0.1](#upgrade-from-01)
- [Limits](#limits)
- [Open decisions](#open-decisions)

## What you get

| Output | File | Holds prompt text? | For |
|---|---|---|---|
| CISO dashboard | `REPORT/report.html` | No | The CISO. Safe to share inside the organization. |
| Summary | `REPORT/report.md` | No | A ticket or an email. |
| Data | `REPORT/findings.json` | No | Other tools. Counts, IDs, masks, keyed hashes. |
| Forensic lab (opt-in) | `REPORT/forensic/` | **Yes** | The admin who must check a finding. Stays on the machine. |

On one real Claude Team export (49 users, 3,437 conversations with content,
139,368 records) the rules-only scan took 77 seconds in Docker. With the local
model, the estimate for the same export is 28 to 30 minutes on one core (not
measured yet on real data).

## How it works

```mermaid
flowchart LR
  M[Export manifest JSON] --> F[fetch-export<br/>browser download of the ZIP parts]
  F --> I[(input folder<br/>ZIP parts, bundles, API dump)]
  subgraph scan[The scan, on this computer]
    I --> R[Readers<br/>one normalized record for each message, file, tool call]
    R --> RU[Rules<br/>100% of the records]
    R --> LM[Local model, when installed<br/>every user message]
    RU --> A[Analysis<br/>findings, connectors, hosts, risk score]
    LM --> A
    A --> REP[report.html, report.md, findings.json]
    A -. --forensic .-> LAB[forensic/ pages<br/>prompt text, local only]
  end
```

1. **Get the data.** One or more of the inputs below. This step talks to
   claude.ai or to the Compliance API. The scan steps do not need the internet:
   a guard blocks network and process calls during the scan (exit 4).
2. **Read.** Each reader turns its input into the same `Record`. A reader counts
   what it skipped and what it did not recognize. An unknown shape stops the scan.
3. **Detect.** The rules run on each record that the organization sent: user
   messages, files, project documents, tool calls and tool results. The local
   model, when it is installed, reads every user message.
4. **Report.** Counts, masks and the plan go to the dashboard. Clear text goes
   only to the forensic lab, and only when you ask for it.

## Requirements

- Docker (recommended): the image holds Python, numpy, the local model and the
  code (see [Quick start](#quick-start)). Docker Desktop: allow 6 GB of memory
  or more for a large export.
- Or Python 3.11 or later, from a clone. On a Mac, `/usr/bin/python3` is 3.9: install a newer
  Python and set `AGEN_SCAN_PYTHON` to it (see [Upgrade from 0.1](#upgrade-from-01)).
- The rules need no Python package. They use the standard library only.
- The local model (on by default) needs numpy and the `agenscan-model` package: about
  300 MB on disk with numpy. It uses one CPU core, so the computer stays usable.
- Memory: the readers load the whole export, so a large export needs RAM in
  proportion to its size.
- Optional: `pipx`, to install the `agen-scan` command from a clone.

## Ways to get the data

| Input | Scan option | Plan | Who acts | Covers |
|---|---|---|---|---|
| Organization data export | `--claude-export PATH` | Claude Team, Claude Enterprise | Primary Owner starts the export in the organization settings | Chats, attached file text and project documents of all members |
| Compliance API, one command | `--fetch-claude DIR` | Claude Enterprise | Primary Owner creates a Compliance Access Key | Chats, plus Claude Code and Cowork session transcripts. The scan fetches them into `DIR`, then scans `DIR` with no network. `DIR` must be outside the report folder: it holds the prompts in clear text. |
| Compliance API, two steps | `fetch-claude`, then `--claude-api-dump DIR` | Claude Enterprise | The same | The same |
| ChatGPT data export | `--chatgpt-export PATH` | ChatGPT personal accounts, and Edu when the admin allows it | The user asks for the export in the ChatGPT settings | The chats of that one account, every branch of an edited chat |
| Device collector | `--device-bundles DIR` | Any plan | Admin deploys one script (MDM or by hand) | Claude Code and Codex transcripts on each device, MCP server inventory |

You can give more than one input to one scan.

## Quick start

### Docker (recommended)

The release image holds Python, numpy, the local model and the code. It is on
Docker Hub (`frontegg/agen-scan`) from the 1.0.0 release. The same image is on
`ghcr.io/frontegg/agen-scan`. Put the export in `./input`, then scan with no
network:

```sh
docker pull frontegg/agen-scan:1.0.0
mkdir -p input report
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  -v "$PWD/input:/input:ro" -v "$PWD/report:/report" \
  frontegg/agen-scan:1.0.0 scan --claude-export /input/export.zip --out /report
```

Open `report/report.html`. `--network none` gives the container no network at
all. The image prints its version and model pin with `--version`.

Before the 1.0.0 release, `1.0.0` is not on Docker Hub yet. In the pull, run and
attestation commands, use the same image of a main commit instead: `frontegg/agen-scan:sha-<first 12 characters
of the commit>` (the Docker Hub tag list shows them). Every such image from a
commit with the model rule has the model: `--version` prints an `agenscan-model`
line.

Check where the image came from (GitHub CLI):

```sh
gh attestation verify oci://docker.io/frontegg/agen-scan:1.0.0 --repo frontegg/agen-scan
```

### From a clone (Python)

Install the `agen-scan` command from a clone. `pipx install .` installs the
core only: install the local model too (see [Local model](#local-model)), or
scan with the rules only:

```sh
pipx install .
agen-scan scan --claude-export /path/to/export.zip --model off --out /path/to/report
```

The scan uses the local model by default. Without it, the scan stops with
exit 2 and says how to install it. With `--model off` the six categories that
only the local model checks show "Not scanned" in the report.

To update a host install, run `git pull && pipx install --force .`. Without
`--force`, `pipx` does nothing.

Keep real data out of a synced or shared folder. `./agen-scan` and the Docker
path use `./input` and `./agen-scan-report`; set `AGEN_SCAN_INPUT` and
`AGEN_SCAN_REPORT` to use other folders:

```sh
export AGEN_SCAN_INPUT=$HOME/agen-scan/input AGEN_SCAN_REPORT=$HOME/agen-scan/report
```

### Input 1: organization data export

The Primary Owner starts the export in the Claude organization settings.
Claude gives a manifest: a small JSON file with one download link for each
part of the export. One command does the remaining steps:

```sh
./agen-scan /path/to/manifest.json --pseudonymize-users
```

1. It reads the manifest. It accepts `https://claude.ai` links only.
2. It gets each ZIP part into `./input/export`. The links need the browser
   login of the Primary Owner. So the command opens all the links in the default
   browser and moves each file from `~/Downloads` as it arrives. A link
   stops after one use: one dead link does not stop the other parts. A part that is
   already there is skipped: you can run the command again.
3. It scans the parts on this computer and writes the report to
   `./agen-scan-report`. The parts are read in place.

The command uses `AGEN_SCAN_PYTHON` (default `python3`) for all three steps. It
stops before step 1 when that Python is older than 3.11. To do step 2 by hand,
save the ZIP parts into `./input/export` and run:

```sh
agen-scan scan --claude-export ./input/export --out ./agen-scan-report
```

An older export is one ZIP file: `--claude-export /input/export.zip`.

If the scan stops with "the export format is not known", print the shape of
the export. The output holds file names, key names, types and counts. It holds
no value, so it is safe to share in a bug report.

```sh
agen-scan inspect ./input/export.zip
```

### Input 2: Compliance API (Claude Enterprise)

The Primary Owner enables the Compliance API and creates a Compliance Access
Key with the scope `read:compliance_user_data` (and `read:compliance_org_data`
for user emails). Do not give the key a delete scope.

One command fetches and scans:

```sh
export ANTHROPIC_COMPLIANCE_ACCESS_KEY=...       # read from the environment only
agen-scan scan --fetch-claude ./input/claude-api --since-days 90 --out ./agen-scan-report
```

1. It checks the options first: the key, the model options and the report
   folder. `./input/claude-api` must be a new or an empty folder: a folder with
   an older dump stops with exit 2 (`error: ./input/claude-api is not empty. …`),
   because old chats would mix into the new report. Nothing is deleted.
2. It reads the chats (and the Claude Code and Cowork sessions) from the
   Compliance API into `./input/claude-api`, outside the egress guard. It
   prints `fetched <N> chats into ./input/claude-api`.
3. It scans that folder as `--claude-api-dump`, inside the egress guard, with no
   network.

A fetch error (for example a wrong key: `error: HTTP 401: <message>
(request-id <id>)`) stops with exit 2 before the scan: no report. `--since-days N`
and `--max-chats N` (1 or more) and `--no-sessions` limit the fetch; they need
`--fetch-claude` (exit 2 without it). It can be combined with the other inputs.
When the fetch cannot read a part (the user list or the local sessions), or it
stops at `--max-chats`, it prints a `note:` line, and the report shows the gap
under "The input has limits". When a step after the fetch fails, the folder
stays: scan it again with `--claude-api-dump`. Ctrl-C during the fetch leaves a partial folder and no
report: fetch again into a new folder.
With `--isolate`, it first checks that isolation works (else exit 2, nothing is
fetched), fetches with the network, and then scans the folder in the isolated
process.

The same in two steps, into another new folder:

```sh
agen-scan fetch-claude --out ./input/claude-api-dump --since-days 90
agen-scan scan --claude-api-dump ./input/claude-api-dump --out ./agen-scan-report
```

`fetch-claude` has the same folder rule. A usage error (no key, a folder that is
not empty, a limit under 1) gives exit 2; a fetch error gives exit 3; a write
error (`error: cannot write <path>: <reason>`) gives exit 2.

The fetch talks to `api.anthropic.com` only and runs no model. It sends
`x-api-key` and `anthropic-version` on every call. On 429 it waits `retry-after`
(at most 120 seconds; without it, the back-off) and asks for the same page again; it retries a 500 only with
`x-should-retry: true`, and 502, 503, 504 and 529 with a back-off from 1 to 60
seconds; other errors stop it. It does not follow a redirect (3xx): that is an
error, so the key never goes to another host. The scan does not need the internet.
The fetch sets the folder to mode 0700 (also an empty folder that was there) and
writes each file with mode 0600: the folder holds prompt text. It stays after
the scan, so you can scan it again with no network: delete it when you are done. The fetch
was tested against a mock server only, not against a live organization.

### Input 3: ChatGPT data export

A ChatGPT personal or Edu user asks for the export in the ChatGPT settings
and gets a ZIP link by email (it stops working 24 hours after it arrives). A ChatGPT Business or
Enterprise workspace cannot export: see [Limits](#limits).

```sh
agen-scan scan --chatgpt-export /path/to/chatgpt-export.zip --out ./agen-scan-report
```

- It reads `conversations.json`, or `conversations-000.json`,
  `conversations-001.json`, … in number order (`-2` before `-10`), and `user.json` for the owner
  (`email`, else `id`, else `chatgpt user`). A ZIP file or the unpacked folder.
  One export per path: a path with more than one `user.json` stops the scan
  (exit 2). Give `--chatgpt-export` once for each export.
- It reads every message of each chat, also the first version of an edited
  prompt: that version also left the computer.
- User, assistant and tool messages are read; system messages are not. An
  assistant message to a tool (its `recipient` is not `all`, for example
  `python` or `browser`) is a tool call with that tool name. Text,
  code and code output are read, and in voice mode the transcription of
  what was said. Images, audio, video, reasoning (`thoughts`) and other
  content types are counted in the read statistics of the report, not read.
- OpenAI publishes no schema for the export. The field names come from
  open-source parsers. If the scan stops with "the export format is not
  known", the error names the file and shows key names only.

### Input 4: device collector

`collector/collect.sh` (macOS, Linux) and `collector/collect.ps1` (Windows)
copy AI coding assistant transcripts of a device into one bundle.

```sh
sh collect.sh --out /path/owned/by/admin --days 30
```

- Run as the user: it collects that user. Run as root: it collects every home.
- It is read-only and copies from a fixed list of paths:
  `~/.claude/projects/**/*.jsonl` and `~/.codex/sessions/**/rollout-*.jsonl`.
- It never copies a credential file.
- The MCP inventory (`mcp_inventory.py`, needs `python3`) writes server names,
  the scheme and host of a URL, the command name, flag names and the package
  name. It never writes an env value, a header value, a URL path, a URL query
  string or an argument value. The scanner applies the same cut again.
- Each source gets half of the size cap (`--max-mb`). A bundle that reached
  the cap says so, and the report shows it as a limit.
- `--upload-url` sends the bundle with an HTTPS PUT, for example to a
  pre-signed bucket URL, and then deletes the local copy.

Put the bundles in `./input/bundles`, then:

```sh
agen-scan scan --device-bundles ./input/bundles --out ./agen-scan-report
```

A bundle holds prompt text. Keep it in a place only the admin can read.

### Docker Compose from a clone

Every service uses the published image, with the local model:
`AGEN_SCAN_IMAGE`, default `frontegg/agen-scan:latest`. `latest` exists from the
first version release (1.0.0). Before it, set the image of a main commit that has
this rule: `export AGEN_SCAN_IMAGE=frontegg/agen-scan:sha-<first 12 characters of
the commit>` (the tags on Docker Hub list them). Its build fails without the model,
so every such image has it. Check with
`docker run --rm <image> --version`: it prints an `agenscan-model` line. The
`scan` service runs with `network_mode: none`.

```sh
export AGEN_SCAN_UID=$(id -u) AGEN_SCAN_GID=$(id -g)
mkdir -p input agen-scan-report        # put the input in ./input
docker compose pull scan               # the published image
docker compose run --rm scan --claude-export /input/export.zip
docker compose run --rm inspect /input/export.zip
```

On Linux, the `export` line is necessary: the containers then run as your
user and can write the report and the fetch folder. Run it once in each shell,
before `fetch` and `scan`.

Claude Enterprise: the `fetch` service reads the Compliance API (it needs the
internet). Each run writes to a new folder, `./input/claude-api-<UTC date-time>`,
because a fetch writes only into a new or empty folder. It prints that folder:
scan it as `/input/<folder>`.

```sh
export ANTHROPIC_COMPLIANCE_ACCESS_KEY=...
docker compose --profile api run --rm fetch --since-days 90
#   fetched N chats and M sessions into /input/claude-api-20261206T120000Z (R requests)
docker compose run --rm scan --claude-api-dump /input/claude-api-20261206T120000Z
```

Add `--out /input/NAME` after `fetch` to choose the folder yourself.

## Local model

The local model is a small text classifier (`agenscan-model`, base model
potion-base-8M, about 30 MB). It gives each user message a score for each of
the 10 categories. A category fires when the score of a conversation reaches the
threshold of that category. The model runs on this computer with numpy and the
standard library, on one CPU core. It never downloads a file.

Each core release accepts one exact model: the scan checks the SHA-256 of the
model files against a hash in the code. A changed or older model folder stops
the scan (exit 2).

**Until 1.0.0 the install is a developer install.** Keep the venv outside the
clone:

```sh
# 1. Copy the current model files into the model package of the clone.
#    (~/agen-demo/model-rc1, or ~/agen-demo/model-rc2 when it exists.)
cp ~/agen-demo/model-rc1/* packaging/agenscan-model/agenscan_model/

# 2. Make a venv outside the clone with numpy and the model package.
python3 -m venv ~/.venvs/agenscan        # Python 3.11 or later
~/.venvs/agenscan/bin/pip install numpy -e packaging/agenscan-model

# 3. Scan with that Python.
AGEN_SCAN_PYTHON=~/.venvs/agenscan/bin/python ./agen-scan /path/to/manifest.json
```

`git` ignores the model files in `packaging/agenscan-model/agenscan_model/`.
Check the install with `~/.venvs/agenscan/bin/python -m agenscan --version`: it
prints the core version and the `agenscan-model` version with its manifest hash.

With the model installed, the scan reads every user message. It prints one line
when the model is loaded, and a progress line with the time left every 2,000
user messages. `--model off` turns it off. `--model-dir DIR` loads the model
from a folder (for example on a computer with no internet); the same hash check
applies.

## Options

| Option | Meaning |
|---|---|
| `--model on\|off` | The local model. Default: on; the scan stops with exit 2 when the model is not installed. `off` runs the rules only and nothing of the model, also when the installed model is broken. |
| `--model-dir DIR` | Load the local model from this folder. It turns the model on. Not with `--model off`. |
| `--pseudonymize-users` | Replace user names with pseudonyms that are stable inside one run. The inputs are named `<source>: input 1`, `input 2`, …, with no folder or file name. |
| `--forensic` | Also write the forensic lab. See below. Not with `--pseudonymize-users`. |
| `--isolate` | Run the scan with no network at the OS level, in addition to the egress guard. Linux: the scan runs again under `unshare -rn`. macOS: under `sandbox-exec -p '(version 1)(allow default)(deny network*)'`. Ubuntu 23.10 and later block this by default; allow it with `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, or use airplane mode. Other systems, or a tool that fails (for example, user namespaces are off): exit 2 with `error: --isolate is not available on this system. Use airplane mode.` The exit code and output of the scan pass through. |
| `--since-days N`, `--max-chats N`, `--no-sessions` | Limit the fetch of `--fetch-claude`. N is 1 or more. Exit 2 without `--fetch-claude`. |
| `AGEN_SCAN_PYTHON` | The Python that `./agen-scan` uses. Default `python3`. Python 3.11 or later. |
| `AGEN_SCAN_DEBUG=1` | Print the full traceback of an unexpected error. It can hold prompt text: use it only on your own machine. |

Removed in 1.0: `--llm`, `--llm-max`, `--ollama-url` and `--model NAME` stop with
exit 2 and a message. `AGEN_SCAN_MODEL` and `OLLAMA_URL` give a warning.

| Case | Exit | What happens |
|---|---|---|
| Model not installed (default, or `--model on`) | 2 | `error: the local model is not installed. Install it with: … Or use --model off (the rules only: 6 categories not scanned).` No report. |
| Model installed, numpy missing or broken | 2 | `error: the local model cannot start: numpy: …` No report. |
| Changed, older or incomplete model folder | 2 | `error: <the file>. Reinstall with … check --model-dir, or use --model off.` No report. |
| `--model off --model-dir DIR` | 2 | `error: --model-dir needs the local model. Remove --model off.` |
| No category passed the quality check | 0 | `local model: no category passed the quality check in this version; scoring skipped.` |
| No user message could be scored | 2 | `error: the local model could not score any message (<error class>). Use --model off.` |
| More than 1% of the user messages could not be scored | 0 | A warning with the count and the first error class. |
| Out of memory | 2 | `error: out of memory while <reading the export \| scoring> (<size> MB). …` When a file could not be read, the size is `at least <size> MB (some files could not be read)`. |
| The report cannot be written | 2 | `error: cannot write <path>: <reason>` |
| `fetch-claude` or `--fetch-claude` cannot write the dump | 2 | `error: cannot write <path>: <reason>` |
| `--fetch-claude`: no key, a folder that is not empty, a limit under 1, or a fetch error | 2 | `error: set ANTHROPIC_COMPLIANCE_ACCESS_KEY. …`, `error: <DIR> is not empty. …`, `error: <option> must be 1 or more.` or `error: HTTP <status>: <message> (request-id <id>)`. No scan, no report. |
| `--since-days`, `--max-chats` or `--no-sessions` without `--fetch-claude` | 2 | `error: <option> needs --fetch-claude.` |
| `--fetch-claude`, a failure after the fetch | its code | The error, then `note: <DIR> stays and holds the fetched chats. Scan it again with --claude-api-dump <DIR>.` |
| Unexpected error | 1 | `error: <class> in <module>. This is a bug: …` and the code lines, without the error text. |
| The egress guard cannot start (another audit hook in this Python refused it) | 2 | `error: the egress guard cannot start: …` The scan does not read the input. No report. |
| A network or process call during the scan | 4 | `error: <call> from <module> was blocked during the scan. This is a bug: report it with this line.` After the local model started to load, also `Use --model off to scan with the rules only.` No report. |
| `--isolate` not available on this system | 2 | `error: --isolate is not available on this system. Use airplane mode.` The scan does not run. |
| Ctrl-C | 130 | No report. During the fetch of `--fetch-claude`: `interrupted: no report was written. <DIR> holds a partial fetch. …` |

Every exit-2 message about the local model names `--model off`. Exit 4 wins
over the other codes: when code caught a blocked call and the scan then stopped
for another reason, the scan still stops with exit 4.

### The report

`report.html` is one file with no script and no external request (system
fonts only). It reads like scanner output on paper: light by default, dark when
the system asks for it, and a light theme in print. From the top:

- The scan command (each input by its file or folder name only) and a run log.
- The finding counts by severity, as text tags (`[CRITICAL]`, `[HIGH]`, …).
- A risk score from 0 to 100 and the four drivers behind it. The score is a
  model of this tool, not a standard. Coverage and method shows how it is built.
- "Do this first": the actions with the numbers of this organization. Each one
  has a fix for now and the type of control that prevents it. No product name.
- Risk by category (all 10 categories, each with its state), findings by month,
  key findings, the users with the most risk and the most used connectors.
- Findings (each finding by detector), Users, Conversations, Connectors and
  internet hosts, Remediation plan, Coverage and method.

Every count is a link to the findings behind it, with plain anchors (no script):

| Click | Opens |
|---|---|
| A severity tile | That severity: its detectors, users and conversations |
| A category or a month | Its detectors, users and conversations |
| A user | The user's detectors and each conversation with a finding |
| A connector | Its server, tools, users and the findings in its tool data |
| A conversation ID | Every finding of that conversation: detector, date, place, tool, mask |
| A detector | Each finding of that detector |

Each block has a link back to its section. The HTML holds up to 10,000 findings
(about 11 MB for 7,000) and 1,000 rows a table; `findings.json` always holds all
of them, and each cut says so.

The vendor shows only as "by Agen.co" and one footer link to agen.co. A secret value that looks
like a documentation placeholder, for example `xoxb-your-token`, is not counted.

### Forensic lab

`--forensic` writes static pages into `REPORT/forensic`, for the admin who must
check a finding:

- `index.html`: each match by detector and by user. A row opens the
  conversation at the record that holds the match, with the match marked.
- `connectors.html`: each connector, its server, and each tool call: the user,
  the time, the tool and the URLs in the call.
- `c/`: one page for each conversation.

**These pages hold prompt text and clear secrets.** `report.html` does not.
Share the report; keep the `forensic` folder on the machine. The pages have no
script and all text is escaped. Folder mode is `0700`, file mode `0600`.
A scan without `--forensic` does not delete an old `forensic` folder in
`REPORT`. It prints `warning: REPORT/forensic is from an earlier run and holds
prompt text. Delete it before you share this folder.`

From a clone without an install: `python3 -m agenscan scan ...` (Python 3.11 or later).

## What it detects

- **Rules, on 100% of the data.** Private keys, cloud and API keys, tokens,
  connection strings, secrets in assignments, payment cards (issuer prefix and
  Luhn check), IBAN (checksum), US Social Security numbers, Israeli ID numbers
  (checksum and context word), bulk email lists, source code blocks.
- **Local model, on user messages only.** Every user message, at any length.
  Categories: source code, customer data, personal data, financial data, legal
  and contracts, HR data, health data, strategy and M&A, security internals.
  Credentials stay with the rules. A message is cut at 32,768 characters and 8
  chunks of 512 tokens; the report counts the cut messages. The model does not
  read files, project documents or tool results. Each model finding is
  **medium**, with its score. Treat it as a lead to review.
- **Inventory.** MCP servers and connectors, with call counts, users and dates. The
  internet hosts in the tool calls (host only in the report).

Only data that the organization sent is scanned: user messages, files, project
documents, tool calls and tool results. Assistant text is not scanned.

Each category in the report has a state (`summary.by_category` in `findings.json`):

| State | Meaning |
|---|---|
| Found | A rule or the local model found it. The row says which: rules, local model or both. |
| None found | Every check of the category ran and found nothing. |
| Partial | The rules found nothing; the local model did not check (not scanned, not covered or not checked). |
| Not scanned | The local model did not run: off, not installed, or a release without the model. |
| Not covered | The local model did not pass the quality check for this category in this version. |
| Not checked | The category was turned off after the release. |

## Safety design

- The local model returns 10 numbers for each text. No model text reaches the
  report. The remediation plan is fixed text keyed on the finding types.
- The model files are checked before use: one pinned hash of `MANIFEST.json` in
  the code, and the hash of each file in the manifest. The model never
  downloads a file.
- **Egress guard.** During `scan` (with and without the local model), a Python
  audit hook blocks these calls: socket connect, send to an address
  (`sendto`, `sendmsg`), bind, DNS and address lookups (`getaddrinfo`,
  `gethostbyname`, `gethostbyaddr`, `getnameinfo`), and new processes
  (`subprocess`, `os.system`, `os.exec*`, `os.posix_spawn*`, `os.spawn*`,
  `os.fork`, `os.forkpty`, `os.startfile`, and `multiprocessing`: Windows
  `CreateProcess` and the POSIX `_posixsubprocess.fork_exec`). The guard starts
  before the local model imports numpy. A blocked call stops the scan with
  exit 4 and no report, also when code catches the error: the scan checks a
  flag before it writes the report. If another audit hook in this Python
  refuses the guard, the scan does not start (exit 2). The fetch commands
  (`fetch-export`, `fetch-claude`) use the network and run without the guard.
  `scan --fetch-claude` fetches first, without the guard, and then starts the
  guard for the scan: the scan stage has the same guard as every other scan.
- **OS isolation (`--isolate`).** An option, off by default. The scan starts
  again with no network from the operating system: Linux `unshare -rn`, macOS
  `sandbox-exec` with `(deny network*)`. The new process has its own egress
  guard. This also covers native code that the guard does not see. It never
  runs without isolation: if the tool is missing or fails, the scan stops
  with exit 2. The new process runs the same Python with `-P` and the same
  command line. With `--fetch-claude DIR`, the parent fetches first, and the
  new process gets `--claude-api-dump DIR` without the fetch options. The new
  process never gets `ANTHROPIC_COMPLIANCE_ACCESS_KEY` or `AGEN_SCAN_API_BASE`:
  a scan does not fetch. It imports agenscan from the same folder as the
  parent: when that folder is not a site-packages folder (a clone), it comes
  first on `PYTHONPATH`; an installed agenscan is found on the normal path.
  `-P` keeps the current folder off the import path. On Ctrl-C the parent
  waits for the new process to remove its temp files. The parent sets
  `AGEN_SCAN_ISOLATED` to its own pid, and the new process accepts it only
  when it equals its parent pid. The marker is not trusted alone: it only
  stops a second start. Before the scan, the new process proves that it is
  isolated, else it exits 2. Linux: `/proc/self/net/dev` lists only `lo`.
  macOS: a connection to a loopback listener in the same process fails with
  "Operation not permitted". Other systems: no proof, so exit 2. A marker set
  by hand therefore cannot start a scan with the network on.
- **What the guard is not.** It stops accidental network and process calls from
  Python code: agenscan, its readers and the Python code of numpy. It is not a
  barrier against malicious code in the same process. `ctypes` calls, native
  code (C code in numpy) and code that runs when Python starts (`.pth` files,
  `sitecustomize`) are outside it. It does not block traffic on a socket that
  was open before the scan, or `open()` on a network path (a Windows UNC path,
  an SMB or NFS mount): the operating system sends that file traffic.
- The `model` extra adds numpy and `agenscan-model` only. numpy is a range
  (`numpy>=1.26,<3`) with no hash pin: a numpy release inside the range that we
  did not test is not checked.
- Network monitor check (zero connections during a scan, on macOS, Linux and
  Windows): **not done yet.** It is required before the 1.0.0 release.
- A matched value is never written. The report shows a mask (first two and last
  two characters) and a keyed hash. The key lives in memory for one run.
- All report text is HTML-escaped. Report files are written with mode `0600`.
- Every reader counts what it skipped and what it did not recognize. An input
  with an unknown shape stops the scan. It does not give a clean report.

### Check that the scan stays on this computer

1. Get the export, and before you disconnect, either pull the image (see
   [Quick start](#quick-start)) or install agen-scan and the local model (see
   [Local model](#local-model)). Without the model the default host scan stops
   with exit 2; `--model off` in step 3 runs the rules only.
2. Disconnect this computer from all networks (airplane mode, or remove the
   cable). Or add `--isolate` in step 3: the scan then runs with no network from
   the operating system (Linux and macOS).
3. Run the scan: `agen-scan scan --claude-export /path/to/export --out report`.
   With the image, run the `docker run` command of [Quick start](#quick-start)
   (it has `--network none` already).
4. Make sure that the scan ends with exit 0 and that `report/report.html`
   opens. The local model line in the output shows that the model ran.
5. Connect the computer again.

For a second check, run a network monitor during a scan. On Linux:
`strace -f -e trace=network agen-scan scan …` shows every network system call
of the scan process.

## The risk score

A score from 0 to 100. It is the sum of four drivers. **It is a model of this
tool, not a standard**, and the weights are not final.

| Driver | Maximum | From |
|---|---|---|
| Exposed secrets | 30 | Distinct critical secret values |
| Sensitive data | 25 | High findings of personal, financial and other regulated data |
| Spread across users | 25 | The share of users with a critical or high finding |
| Connector surface | 20 | Connectors that give an assistant access to other systems |

A count driver grows with the logarithm of the count. Levels: 0 to 24 low, 25 to
49 medium, 50 to 74 high, 75 to 100 critical. Local model findings are medium,
so they do not add to the score. The code is `risk_score` in
`agenscan/analyze.py`.

## Repository layout

| Path | What it is |
|---|---|
| `pyproject.toml`, `LICENSE` | Package metadata (command `agen-scan`), Apache-2.0 licence |
| `.github/workflows/test.yml` | CI: unit tests and the wheel check |
| `agen-scan` | Shell wrapper: manifest to report in one command, on this computer |
| `docker-compose.yml`, `Dockerfile` | Optional image: the scan (`network_mode: none`), the API fetch, `inspect` |
| `agenscan/__main__.py` | Command line: `scan`, `inspect`, `fetch-export`, `fetch-claude` |
| `agenscan/records.py` | The normalized `Record` and the read statistics |
| `agenscan/readers/` | `claude_export`, `claude_api_dump`, `chatgpt_export`, `device_bundle`, shared block parser |
| `agenscan/export_fetch.py` | Reads the export manifest and gets the ZIP parts through the browser |
| `agenscan/claude_api.py` | Compliance API fetch (Claude Enterprise) |
| `agenscan/rules.py` | The open detection rules and the placeholder filter |
| `agenscan/classifier.py`, `agenscan/wordpiece.py` | The local model: integrity check, tokenizer, scoring |
| `agenscan/egress.py` | The egress guard: blocks network and process calls during a scan |
| `agenscan/analyze.py` | Findings, connectors, hosts, summaries, risk score |
| `agenscan/remediation.py` | The fixed remediation playbook |
| `agenscan/branding.py` | The Agen.co site link and the mapping from a finding to an Agen.co module (`plan[].module` in findings.json) |
| `agenscan/report.py` | `report.html`, `report.md`, `findings.json` |
| `agenscan/forensic.py` | The forensic lab pages |
| `agenscan/shape.py` | `inspect`: the shape of an export with no values |
| `collector/` | Device collector for macOS, Linux (`collect.sh`) and Windows (`collect.ps1`), MCP inventory |
| `packaging/agenscan-model/` | The `agenscan-model` package (the model files are built, not committed) |
| `training/` | Labelling, training and evaluation tools for the local model (not in the wheel) |
| `tests/` | Unit and end-to-end tests on synthetic data only. `tests/synthetic.py`: the synthetic world, its writers and the mock Compliance API |

## Development

```sh
python3 -m unittest discover -s tests -t .        # all tests, no network, no Docker
python3 -m agenscan scan --claude-export /path/to/export --model off --out /path/to/report
python3 -m tests.synthetic --out /path/to/folder --size 2000  # synthetic Claude and ChatGPT exports
docker build -t agen-scan:dev . && docker run --rm --network none agen-scan:dev --version   # a clone build has no model: scan with --model off
```

Rules for a change:

- **No real data in the repository.** Fixtures are synthetic. `.gitignore`
  blocks ZIP files, manifests, reports and the `input` folder. Keep real input
  and reports in a folder outside the repository (`AGEN_SCAN_INPUT`,
  `AGEN_SCAN_REPORT`).
- The core package uses the standard library only. numpy is allowed only in
  the `model` extra and is imported only by `agenscan/classifier.py`. torch and
  model2vec are allowed only in `training/`. Use no other AI service.
- Text from an input is untrusted. Escape it. Do not add script to a report page.
- A new reader must count what it skips and what it does not recognize.
- Update this README with the change.

## What is tested

| Part | State |
|---|---|
| Rules, analysis, report, command line | Unit tests on synthetic data |
| Local model runtime | Unit tests with a small fixture model (with and without numpy). The 1.0.0rc1 candidate was run on synthetic data. |
| Egress guard | Unit tests: each blocked call, exit 4 with no report (also when code catches the error), fetch commands not blocked, no network module imported by a scan. Linux, macOS and Windows in CI. **The network monitor check per operating system is not done yet.** |
| Device collector (`collect.sh`), MCP inventory and device reader | Unit tests, and one real macOS device with Claude Code and Codex (run as the user, not as root) |
| Docker scan (rules only, `network_mode: none`) | Run end to end on synthetic data |
| Organization export download (`./agen-scan`, `fetch-export`) | Unit tests. A real manifest was read. A direct download does not work: the links need a browser login. **The browser path is not yet run end to end.** |
| Organization export reader | Unit tests, and one real Claude Team export in parts (3,831 conversations, 0 unrecognized items). **Projects, memories, design chats and artifacts of the export are not read yet.** |
| Forensic lab | Unit tests, and the same real export. Ten Slack token links were checked: each opens the record with the match. |
| Compliance API fetch and reader, `--fetch-claude` | A mock server built from the public docs, and end-to-end tests: the real command line on a synthetic world through the mock. **Tested against a mock only: not run against a live organization.** |
| ChatGPT export reader | Unit tests, and end-to-end tests on a synthetic export built from the field names of open-source parsers. **Not run on a real export.** |
| End to end, every source | One seeded synthetic world written as a Claude export, a ChatGPT export and the mock Compliance API. The command line in a subprocess finds exactly the planted rule findings, the same for each source; the reports hold no planted secret; the key is in no output file; no request reaches the mock after the fetch. |
| `collect.ps1` (Windows) | **Not tested.** |
| Label quality of the local model | **Checked on synthetic data only.** The check on hand-labelled real conversations is not done. Treat model labels as leads to review, not as facts. |

Run the tests: `python3 -m unittest discover -s tests -t .`

## Troubleshooting

Each entry names the field to check in the `model` block of `findings.json`.
To report a problem, share the `model` block and the output of
`agen-scan --version`. Never share prompt text.

| Symptom | Check | Action |
|---|---|---|
| Slow | `seconds.model`, `threads`, `threads_trusted`, `chunks_per_conversation` | Start a fresh shell (thread variables), or use `--model off` |
| Flags everything | `labels.<name>.threshold` beside the finding `score`; `gate_set` | Report it; use `--model off` |
| Exit 2, hash or pin | The error line (it names the folder), `agen-scan --version` | Reinstall with the command in the message |
| Exit 1 | The error line and the code lines, `agen-scan --version` | Report it; use `--model off`. Use `AGEN_SCAN_DEBUG=1` only on your own machine |
| Exit 4 | The error line (it names the blocked call and the module) | Report it with the line; use `--model off` |
| Verify no egress | — | Do the steps in [Check that the scan stays on this computer](#check-that-the-scan-stays-on-this-computer); run a network monitor during a scan |
| "could not score any message" or "N user messages" warning | The first error class on stderr; `error_types` | Report it with the `model` block |

## Upgrade from 0.1

Version 0.1 ran the scan in Docker with Ollama and a qwen2.5 model on a sealed
network. 1.0 removes Ollama.

| You use | Before | After | What to do |
|---|---|---|---|
| Clone + `./agen-scan` | Docker, Ollama, qwen2.5 | The scan runs on this computer with `python3` (or `AGEN_SCAN_PYTHON`), no Docker. The scan needs numpy and `agenscan-model` for that Python (exit 2 without them), or `--model off` for the rules only. | **Before** `git pull`: `docker compose down -v --remove-orphans`. If you already pulled: `docker compose down --remove-orphans; docker volume rm agen-scan_models; docker network rm agen-scan_sealed; docker rmi ollama/ollama`. |
| Clone + `docker compose` | The sealed network | The published image, `network_mode: none` | The same cleanup, then `docker compose pull scan` (the old `agen-scan:local` image runs 0.1 code). |
| Clone + `./agen-scan` with an old Python (macOS `/usr/bin/python3` is 3.9) | Python ran only the fetch step | Exit 2 before step 1: `agen-scan needs Python 3.11 or later` | Set `AGEN_SCAN_PYTHON` to Python 3.11 or later. |
| Host install from the clone (`pipx install .`) | — | `agen-scan --version` says `1.0.0.dev0` until the release | Update with `git pull && pipx install --force .`. |
| Scripts with `--llm`, `--model NAME`, `--llm-max`, `--ollama-url` | — | Exit 2 with a message | Use `--model on` or `--model off`. |
| Readers of `findings.json` | No `schema_version` | `schema_version: 2` | See the key changes below. |

`findings.json` schema 2: the `model` block is new (`eligible`, `classified`,
`invalid`, `flagged`, `context_overflow` and `model.model` are removed; `errors`
counts user messages); `summary.by_category` holds all 10 categories with
`state`, `detectors` and `reason`, and `worst: null` for a row with no finding;
each finding has `score` (`null` for a rule finding); `findings` holds all
findings, and `html_findings_omitted` (was `findings_omitted`) counts only the
findings that the HTML leaves out. 0.1 and 1.0 risk scores are not comparable.

Rollback to 0.1: `git checkout v0.1.0 && docker compose build && docker compose run --rm pull`.

## Limits

- The readers load the whole export into memory.
- File bodies are scanned only where the source gives extracted text. Images
  and other binary content are not scanned.
- The rules know English keywords and a few Hebrew ones.
- The local model reads user messages only. It reads the first 32,768
  characters and the first 8 chunks of 512 tokens of a message.
- The local model uses one CPU core. The estimate for 139,000 records is 28 to
  30 minutes; the progress line shows the time left after 2,000 user messages.
- A user name, a host name and a project name never go into a finding. With
  `--pseudonymize-users` no user name is in the report at all.
- Not built yet: the ChatGPT Enterprise Compliance API (Compliance Logs
  Platform), because the shape of its message records is not public (the API
  reference needs an admin login), and a Claude Enterprise Inference hooks
  endpoint for a live feed. A ChatGPT Business or Enterprise workspace cannot
  export its chats, so agen-scan cannot read it yet.

## Open decisions

- **Visibility.** The repository is private. The licence is Apache-2.0.
- **Name and home.** `AgenScan` / `agen-scan` are working names.
- **Risk score weights** and the **Agen.co module texts** in `agenscan/branding.py` need a product review.
- **Not read yet:** the projects, memories, design chats and artifacts parts of the export.
