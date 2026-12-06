# AgenScan (`agen-scan`)

A local risk assessment of how an organization uses AI assistants, by Agen.co.

The admin runs it on a machine that the organization owns. It reads the
prompts, files and tool calls that employees and their assistants sent to
Claude. It finds secrets, personal data, financial data and other confidential
material. It shows which connectors and internet hosts the assistants called.
It writes a CISO dashboard with a risk score, an action plan and drill-downs.

**No data leaves the machine.** Detection uses open rules and a local model
through [Ollama](https://ollama.com). The scan runs on a Docker network with
no route to the internet. No other AI service sees the data.

> **Status: 1.0.0 in development; tag v0.1.0 = the Ollama release.**
> Licence: Apache-2.0.
> Read [What is tested](#what-is-tested) before you rely on a result.

## Contents

- [What you get](#what-you-get)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Three ways to get the data](#three-ways-to-get-the-data)
- [Quick start](#quick-start)
- [Options](#options)
- [The report](#the-report)
- [Forensic lab](#forensic-lab)
- [What it detects](#what-it-detects)
- [The risk score](#the-risk-score)
- [Safety design](#safety-design)
- [Repository layout](#repository-layout)
- [Development](#development)
- [What is tested](#what-is-tested)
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
139,368 records) the rules-only scan took 77 seconds in Docker.

## How it works

```mermaid
flowchart LR
  subgraph host[Host: talks to claude.ai only]
    M[Export manifest JSON] --> F[fetch-export<br/>browser download of the ZIP parts]
  end
  F --> I[(input folder<br/>ZIP parts, bundles, API dump)]
  subgraph sealed[Docker network with no route to the internet]
    I --> R[Readers<br/>one normalized record for each message, file, tool call]
    R --> RU[Rules<br/>100% of the records]
    R --> LM[Local model through Ollama<br/>a capped sample of conversations]
    RU --> A[Analysis<br/>findings, connectors, hosts, risk score]
    LM --> A
    A --> REP[report.html, report.md, findings.json]
    A -. --forensic .-> LAB[forensic/ pages<br/>prompt text, local only]
  end
```

1. **Get the data.** One of three inputs (see below). Only this step can use the network.
2. **Read.** Each reader turns its input into the same `Record`. A reader counts
   what it skipped and what it did not recognize. An unknown shape stops the scan.
3. **Detect.** The rules run on each record that the organization sent: user
   messages, files, project documents, tool calls and tool results. The local
   model labels a capped sample of conversations.
4. **Report.** Counts, masks and the plan go to the dashboard. Clear text goes
   only to the forensic lab, and only when you ask for it.

## Requirements

- Docker with Docker Compose, with 8 GB of memory for Docker (the default model uses about 5.6 GB).
- `python3` 3.11 or later on the host, only for the one-command export flow and for runs without Docker.
- No Python packages. The code uses the standard library only.
- Optional: `pipx`, to install the `agen-scan` command from a clone.
- On a Mac, Ollama in Docker runs on the CPU only, so the model step is slow.
  Use `--llm off` for a fast run: the rules find all secrets, IDs and cards.

## Three ways to get the data

| Input | Plan | Who acts | Covers |
|---|---|---|---|
| Organization data export | Claude Team, Claude Enterprise | Primary Owner starts the export in the organization settings | Chats, attached file text and project documents of all members |
| Compliance API | Claude Enterprise | Primary Owner creates a Compliance Access Key | Chats, plus Claude Code and Cowork session transcripts |
| Device collector | Any plan | Admin deploys one script (MDM or by hand) | Claude Code and Codex transcripts on each device, MCP server inventory |

You can give more than one input to one scan.

## Quick start

```sh
# 1. Once: download the local model. This is the only step that needs the internet.
docker compose run --rm pull

# 2. Make the folders and put the input in ./input (see below).
mkdir -p input agen-scan-report

# 3. Scan. The report goes to ./agen-scan-report/report.html
docker compose run --rm scan --claude-export /input/export.zip
```

### Install without Docker

Install the `agen-scan` command from a clone:

```sh
pipx install .
agen-scan scan --claude-export /path/to/export --llm off --out /path/to/report
```

Use `--llm off` until the local model replaces Ollama. The default still calls
Ollama. This install is **not isolated**: the scan can use the network. Only
the Docker path has no network, until the local model is released.

To update a host install, run `git pull && pipx install --force .`. Without
`--force`, `pipx` does nothing.

Keep real data out of a synced or shared folder. Set `AGEN_SCAN_INPUT` and
`AGEN_SCAN_REPORT` to use other folders than `./input` and `./agen-scan-report`:

```sh
export AGEN_SCAN_INPUT=$HOME/agen-scan/input AGEN_SCAN_REPORT=$HOME/agen-scan/report
```

On Linux, set `AGEN_SCAN_UID` and `AGEN_SCAN_GID` to your user, so that the
container can write the report: `AGEN_SCAN_UID=$(id -u) AGEN_SCAN_GID=$(id -g)`.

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
3. It runs the sealed scan on the parts. The parts are read in place.

Steps 1 and 2 run on the host and need `python3`. To do step 2 by hand, save
the ZIP parts into `./input/export` and run:

```sh
docker compose run --rm scan --claude-export /input/export
```

An older export is one ZIP file: `--claude-export /input/export.zip`.

If the scan stops with "the export format is not known", print the shape of
the export. The output holds file names, key names, types and counts. It holds
no value, so it is safe to share in a bug report.

```sh
docker compose run --rm inspect /input/export.zip
```

### Input 2: Compliance API (Claude Enterprise)

The Primary Owner enables the Compliance API and creates a Compliance Access
Key with the scope `read:compliance_user_data` (and `read:compliance_org_data`
for user emails). Do not give the key a delete scope.

```sh
export ANTHROPIC_COMPLIANCE_ACCESS_KEY=...       # read from the environment only
docker compose run --rm fetch --since-days 90    # writes ./input/claude-api
docker compose run --rm scan --claude-api-dump /input/claude-api
```

The fetch step talks to `api.anthropic.com` only and runs no model. The scan
step has no network. `./input/claude-api` holds prompt text: delete it after
the scan.

### Input 3: device collector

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
docker compose run --rm scan --device-bundles /input/bundles
```

A bundle holds prompt text. Keep it in a place only the admin can read.

## Options

| Option | Meaning |
|---|---|
| `--llm off` | Run the rules only. No Ollama needed. |
| `--model NAME` | Ollama model. Default `qwen2.5:7b` (Apache 2.0, 4.7 GB). Also `AGEN_SCAN_MODEL`. |
| `--llm-max N` | Most conversations the model reads. Default 300, largest first. |
| `--pseudonymize-users` | Replace user names with pseudonyms that are stable inside one run. |
| `--forensic` | Also write the forensic lab. See below. Not with `--pseudonymize-users`. |

### The report

`report.html` is one file with no script. The first view is for the CISO:

- A risk score from 0 to 100 and the four drivers behind it. The score is a
  model of this tool, not a standard. The Coverage view shows how it is built.
- "Do this first": the actions with the numbers of this organization.
- Risk by category, findings by month, key findings, the users with the most
  risk and the most used connectors.

The report has the Agen.co brand. Each action shows a fix for now and the
Agen.co module that prevents it (Browser Shield, Endpoint Shield, MCP Gateway,
Discovery, AI Gateway, Threat Analyser). The mapping is in
`agenscan/branding.py`. The fonts in `agenscan/brand` are licensed; see the
README in that folder. Without them the report uses system fonts.

Each number opens a drill-down view: Findings (each finding by detector),
Users, Connectors and internet hosts, Plan, Coverage. A secret value that looks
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

Without Docker: `python3 -m agenscan scan ...` (Python 3.11 or later, no packages).

## What it detects

- **Rules, on 100% of the data.** Private keys, cloud and API keys, tokens,
  connection strings, secrets in assignments, payment cards (issuer prefix and
  Luhn check), IBAN (checksum), US Social Security numbers, Israeli ID numbers
  (checksum and context word), bulk email lists, source code blocks.
- **Local model, on a capped sample.** Labels from a fixed list: credentials,
  source code, customer data, personal data, financial data, legal and
  contracts, HR data, health data, strategy and M&A, security internals. The
  report states the coverage, for example "300 of 4,120 conversations".
- **Inventory.** MCP servers and connectors, with call counts, users and dates. The
  internet hosts in the tool calls (host only in the report).

Only data that the organization sent is scanned: user messages, files, project
documents, tool calls and tool results. Assistant text is not scanned.

## Safety design

- The scanned text is untrusted model input. The model can return only labels
  from the fixed list. Every other answer is rejected and counted.
- No model text reaches the report. The remediation plan is fixed text keyed on
  the finding types.
- A matched value is never written. The report shows a mask (first two and last
  two characters) and a keyed hash. The key lives in memory for one run.
- All report text is HTML-escaped. Report files are written with mode `0600`.
- Every reader counts what it skipped and what it did not recognize. An input
  with an unknown shape stops the scan. It does not give a clean report.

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
49 medium, 50 to 74 high, 75 to 100 critical. The code is `risk_score` in
`agenscan/analyze.py`.

## Repository layout

| Path | What it is |
|---|---|
| `pyproject.toml`, `LICENSE` | Package metadata (command `agen-scan`), Apache-2.0 licence |
| `.github/workflows/test.yml` | CI: unit tests and the wheel check |
| `agen-scan` | Shell wrapper: manifest to report in one command |
| `docker-compose.yml`, `Dockerfile` | The sealed scan, the model download, the API fetch, `inspect` |
| `agenscan/__main__.py` | Command line: `scan`, `inspect`, `fetch-export`, `fetch-claude` |
| `agenscan/records.py` | The normalized `Record` and the read statistics |
| `agenscan/readers/` | `claude_export`, `claude_api_dump`, `device_bundle`, shared block parser |
| `agenscan/export_fetch.py` | Reads the export manifest and gets the ZIP parts through the browser |
| `agenscan/claude_api.py` | Compliance API fetch (Claude Enterprise) |
| `agenscan/rules.py` | The open detection rules and the placeholder filter |
| `agenscan/llm.py` | The Ollama client. The model can return only labels from a fixed list. |
| `agenscan/analyze.py` | Findings, connectors, hosts, summaries, risk score |
| `agenscan/remediation.py` | The fixed remediation playbook |
| `agenscan/branding.py`, `agenscan/brand/` | Agen.co logo, fonts and the mapping from a finding to an Agen.co module |
| `agenscan/report.py` | `report.html` (dashboard), `report.md`, `findings.json` |
| `agenscan/forensic.py` | The forensic lab pages |
| `agenscan/shape.py` | `inspect`: the shape of an export with no values |
| `collector/` | Device collector for macOS, Linux (`collect.sh`) and Windows (`collect.ps1`), MCP inventory |
| `tests/` | Unit tests on synthetic data only |

## Development

```sh
python3 -m unittest discover -s tests -t .        # all tests, no network, no Docker
python3 -m agenscan scan --claude-export /path/to/export --llm off --out /path/to/report
docker compose build scan                          # after a code change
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
| Device collector (`collect.sh`), MCP inventory and device reader | Unit tests, and one real macOS device with Claude Code and Codex (run as the user, not as root) |
| Docker scan with Ollama, and the no-egress network | Run end to end with `qwen2.5:1.5b` and `qwen2.5:7b`, on synthetic data and on one real device bundle |
| Organization export download (`./agen-scan`, `fetch-export`) | Unit tests. A real manifest was read. A direct download does not work: the links need a browser login. **The browser path is not yet run end to end.** |
| Organization export reader | Unit tests, and one real Claude Team export in parts (3,831 conversations, 0 unrecognized items). **Projects, memories, design chats and artifacts of the export are not read yet.** |
| Forensic lab | Unit tests, and the same real export. Ten Slack token links were checked: each opens the record with the match. |
| Compliance API fetch and reader | Mock server built from the public docs. **Not run against a live organization.** |
| `collect.ps1` (Windows) | **Not tested.** |
| Label quality of the local model | **Not measured.** The small test model put many labels on ordinary coding sessions. Treat model labels as leads to review, not as facts. |

Run the tests: `python3 -m unittest discover -s tests -t .`

## Limits

- The export reader loads `conversations.json` into memory.
- File bodies are scanned only where the source gives extracted text. Images
  and other binary content are not scanned.
- The rules know English keywords and a few Hebrew ones.
- The model reads the first 6,000 characters of user text per conversation.
- The model step is slow on a CPU. In Docker on a laptop with 8 GB for Docker,
  the default model took about 60 seconds to load and then 5 to 20 seconds for
  each conversation.
- A user name, a host name and a project name never go into a finding. With
  `--pseudonymize-users` no user name is in the report at all.
- Not built yet: ChatGPT Enterprise (Compliance Logs Platform), a ChatGPT
  export reader, and a Claude Enterprise Inference hooks endpoint for a live feed.

## Open decisions

- **Visibility.** The repository is private. The licence is Apache-2.0.
- **Name and home.** `AgenScan` / `agen-scan` are working names.
- **Fonts.** PP Neue Machina and PP Neue Montreal are licensed. They are not in
  the repository (`.gitignore`). Copy the four `.woff2` files into
  `agenscan/brand` to get the brand fonts in the report.
- **Risk score weights** and the **Agen.co module texts** in `agenscan/branding.py` need a product review.
- **Lighter model.** The 7B model is heavy on a laptop. Options: Ollama on the
  host (uses the GPU), a smaller model, or a small trained classifier.
- **Not read yet:** the projects, memories, design chats and artifacts parts of the export.
