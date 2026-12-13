# Troubleshooting

Find the line you see, then do the action. Back to the [README](../README.md).
Every exit code is in [reference.md](reference.md#exit-codes).

- [Getting the data](#getting-the-data)
- [Docker and files](#docker-and-files)
- [The scan](#the-scan)
- [The local model](#the-local-model)
- [Report a bug](#report-a-bug)
- [What is safe to share](#what-is-safe-to-share)

## Getting the data

| You see | Cause | Do this |
|---|---|---|
| `fetch-export` waits, and no part arrives | The browser saves to another folder | Add `--downloads-dir DIR`. Or save each part by hand into `./input/export/`. |
| `fetch-export` stops with exit 3 | One or more links failed or were used once already | Run the same command again: it skips the parts that are there. If a link is dead, start a new export. |
| `./agen-scan` stops after "[1/3]" or "[2/3]" with no scan | `fetch-export` exited 3, and the wrapper stops on an error | Run `./agen-scan` again, or scan the parts that are there with `agen-scan scan --claude-export ./input/export` |
| `error: set ANTHROPIC_COMPLIANCE_ACCESS_KEY. The key is read from the environment only.` (exit 2) | The key is not in the environment | `read -rs ANTHROPIC_COMPLIANCE_ACCESS_KEY && export ANTHROPIC_COMPLIANCE_ACCESS_KEY`. For Docker, add `-e ANTHROPIC_COMPLIANCE_ACCESS_KEY`. |
| `error: HTTP 401: … (request-id …)` or `HTTP 403` (exit 3 from `fetch-claude`, exit 2 from `scan --fetch-claude`) | A wrong or revoked key, no read access to user data, or a Claude Console Admin API key (it reaches only the Activity Feed) | Make a Compliance Access Key in claude.ai with read access to chats, sessions and the user list. Give the `request-id` value to Anthropic support. |
| `error: HTTP 429: …` | Rate limit for longer than the retries | Fetch again later into a new folder, or use `--since-days` |
| `error: <DIR> is not empty. …` | A fetch writes only into a new or empty folder | Use a new folder name. Nothing was deleted. |
| `interrupted: <DIR> holds a partial fetch. Fetch again into a new folder.` (130) | Ctrl-C during `fetch-claude`, for example in a long full-history fetch | Fetch again into a new folder. Do not scan the partial folder. |
| `interrupted: no report was written. <DIR> holds a partial fetch. …` (130) | Ctrl-C during the fetch step of `scan --fetch-claude` | Fetch again into a new folder. Do not scan the partial folder. |
| `note: …` lines after a fetch | A part could not be read, or `--max-chats` stopped it | The report lists the gap under "The input has limits" |
| `--chatgpt-export /input/chatgpt` stops with `conversations.json not found` | A folder of ZIPs is not one export | Give `--chatgpt-export` once for each ZIP: see the loop in the [README](../README.md#chatgpt-export) |
| The collector prints nothing and writes no bundle (exit 0) | The user has no `~/.claude/projects` and no `~/.codex/sessions` | Nothing to collect for that user. Check the path list in [reference.md](reference.md#device-collector). |
| `wrote <bundle> (0 files, …)` | The folders exist, but no file changed in the last N days | Use a larger `--days`, or skip that user |
| A `curl:` error after `wrote <bundle>`, no `uploaded` line, and a non-zero exit (for example 7) | The `--upload-url` upload failed. The bundle stays in `--out`. Users after it in the same run get no bundle. | In a root run, every user after the failed upload is skipped: run again without `--upload-url` and copy the bundles from `--out`. Or make a new pre-signed URL and run again as each user. |
| `mcp inventory: skipped: …` | No safe `python3`, or `mcp_inventory.py` is not next to `collect.sh` | Deploy both files in one folder. On macOS, install the developer tools. |
| `mcp inventory: failed` | `mcp_inventory.py` stopped with an error for that user. The bundle has the transcripts, with no MCP part. | Run `python3 mcp_inventory.py <home> <folder>` as that user to see the error, and report it |
| The ChatGPT link does not work | It expires 24 hours after it arrives | Export again from ChatGPT settings |

## Docker and files

| You see | Cause | Do this |
|---|---|---|
| `Cannot connect to the Docker daemon`, or `docker: command not found` | Docker is not running, or not installed | Start Docker Desktop (or `sudo systemctl start docker`), or install Docker |
| Windows: `python` opens the Microsoft Store | Python is not installed; Windows has a stub | Install Python 3.8 or later from python.org (tick "Add to PATH"), then open a new terminal |
| `docker compose pull` stops with `manifest unknown` for `frontegg/agen-scan:latest` | `latest` does not exist before 1.0.0, and `AGEN_SCAN_IMAGE` is not set | `export AGEN_SCAN_IMAGE=frontegg/agen-scan:1.0.0-rc1` |
| `Permission denied` on `input/bundles`, or `cp: … No such file or directory` for the bundle glob | On macOS and Linux every bundle is mode 0600, and one that root wrote is owned by root in a root-only folder; or `input/bundles` does not exist | `install -d -m 700 input/bundles`, then `sudo sh -c 'cp "$1"/*.tar.gz input/bundles/' sh <out> &&` `sudo chown "$(id -u):$(id -g)" input/bundles/*.tar.gz` |
| `Permission denied` on `/report` (Linux) | The container user cannot write the report folder | Add `--user "$(id -u):$(id -g)"`. For Compose: `export AGEN_SCAN_UID=$(id -u) AGEN_SCAN_GID=$(id -g)`. |
| You cannot open the report files (Linux) | They belong to uid 10001 (no `--user`) | `sudo chown -R "$(id -u):$(id -g)" report` |
| `Permission denied` on Fedora or RHEL | SELinux labels | Add `:z` to each volume, for example `-v "$PWD/input:/input:ro,z"` |
| `$(id -u)` errors in PowerShell | That is shell syntax for bash | Use the PowerShell command of the README, with no `--user` |
| `/input/...` becomes `C:/Program Files/Git/input/...` | Git Bash changes the path | `export MSYS_NO_PATHCONV=1` |
| Exit 137 | Docker killed the container for lack of memory | Give Docker Desktop 6 GB or more, or scan fewer inputs at a time |

## The scan

| You see | Cause | Do this |
|---|---|---|
| `<path>: not a folder and not a ZIP file` (exit 2) | The input path is wrong | Check the folder names under `./input`. In Docker, paths start with `/input/`. |
| `<path>: conversations.json not found. This is not a Claude data export.` (exit 2) | The path is the wrong folder, the folder is empty, the parts are not `.zip` files, or it is not a Claude export. (The reader looks at every depth below the folder.) For `--chatgpt-export`: a folder of ZIPs. | Give the folder of ZIP parts, or the ZIP itself. For ChatGPT, give each ZIP with its own `--chatgpt-export`. |
| `<path>: conversations.json not found. This is not a ChatGPT data export.` (exit 2) | `--chatgpt-export` got a folder of ZIPs, or a ZIP that is not a ChatGPT export | Give each ZIP with its own `--chatgpt-export` |
| `<path>: not a folder and not a tar file` (exit 2) | `--device-bundles` got a file that is not a `.tar.gz` | Give the folder of bundles, for example `/input/bundles` |
| `<path>: no device bundle found (expected *.tar.gz or a folder with manifest.json)` (exit 2) | The bundle folder is empty, or the copy failed | Copy the bundles again (see the README, Device collector step 2) |
| `<path>: N bundles found, 0 records parsed: {…}` (exit 2) | No transcript line in the bundles could be read. `{…}` counts the unknown line types. | Report it with that line (redact paths and values) and `agen-scan --version` |
| `… The export format is not known.` or `… The export format is not known: {…}` (exit 2) | An export shape that the reader does not know. The `{…}` part lists the unknown keys and counts; it can hold values from the export. | Claude export: run `inspect` and attach its output to an issue. It shows file names, key names and some values: reproduce with synthetic data if you can, or redact the whole output before you post. Docker: `docker run --rm --network none -v "$PWD/input:/input:ro" frontegg/agen-scan:1.0.0-rc1 inspect /input/export`. `inspect` reads a Claude export only. ChatGPT export: attach the full error line and the top-level file names in the ZIP (`unzip -l <file>.zip`, names only). |
| Exit 2 with a usage message | A missing input, a path that does not exist, or a bad option | Read the message: it names the option. `agen-scan scan --help` lists them all. |
| `error: out of memory while …` (exit 2) | The readers load the whole export | Use a computer with more RAM, or give Docker more memory |
| `error: cannot write to the report folder …` | The folder is read-only or is a file | Use another `--out` folder |
| `interrupted: the report is not complete. Run the scan again.` (130) | Ctrl-C | Run the scan again. Do not use a report from an interrupted run. |
| `note: the report may still be opening …` | The scan could not confirm that the browser opened | Open `report/report.html` yourself. This is not an error. |
| `error: --isolate is not available on this system. Use airplane mode.` | No `unshare` or `sandbox-exec`, or user namespaces are off | Use Docker `--network none` or airplane mode. See [safety.md](safety.md#os-isolation---isolate). |
| `error: the egress guard cannot start: … Remove that audit hook …` (exit 2) | Another audit hook (a `sitecustomize` or `.pth` file) is in that Python. The scan read no input. | Remove that hook, or use another Python, or use the image |
| `error: … was blocked during the scan.` (exit 4) | The egress guard stopped a network or process call | A bug: report it with the line. `--model off` scans with the rules only. |
| `error: <class> in <module>. This is a bug: …` (exit 1, `scan`) | An unexpected error. Other commands print a Python traceback. | Report it with the line and the code lines. Use `AGEN_SCAN_DEBUG=1` only on your own computer: it can print prompt text. |
| `agen-scan needs Python 3.11 or later` | `./agen-scan` found an old Python (macOS `/usr/bin/python3` is 3.9) | Install Python 3.11 or later and set `AGEN_SCAN_PYTHON` to it |

## The local model

Each row names the field to check in the `model` block of `findings.json`.

| You see | Check | Do this |
|---|---|---|
| `error: the local model is not installed …` | — | Install `agenscan[model]`, use the image, or add `--model off` |
| `error: the local model cannot start: numpy: …` | — | Reinstall `agenscan[model]` |
| A hash or pin error (it names the folder) | `agen-scan --version` | Reinstall with the command in the message, or check `--model-dir` |
| Slow | `seconds.model`, `threads` | The model uses one core on purpose. Close other heavy jobs, or use `--model off`. |
| It flags too much | `labels.<name>.threshold` beside the finding `score` | Model findings are leads to review. Report it with the `model` block. |
| `could not score any message` or a warning with a count | `error_types` | Report it with the `model` block |

## Report a bug

Open an issue at https://github.com/frontegg/agen-scan/issues with the bug report form. It asks for:

1. `agen-scan --version` (or `docker run --rm <image> --version`).
2. How you ran it: Docker (with the image tag or digest) or an install without Docker.
   Your OS and CPU (`uname -sm`, or Windows and its version).
3. The command line, with your folder names replaced.
4. The exit code and the error lines. Redact paths and values in them.
5. For an input error with a Claude export: the output of `inspect` (`agen-scan inspect <path>`, or the Docker form above). Reproduce with synthetic data if you can, or redact names and values in the whole output.
6. For a model problem: the `model` block of `findings.json`.

Security problems go to private vulnerability reporting, not to an issue: see
[SECURITY.md](../SECURITY.md).

## What is safe to share

| Safe to share | Never share |
|---|---|
| `agen-scan --version`, exit codes, and error lines after you redact paths and values | The export, the API dump folder, collector bundles |
| `agen-scan inspect` output, after you redact names and values | `report/forensic/` (prompt text and unmasked secrets) |
| The `model` block of `findings.json` | `AGEN_SCAN_DEBUG=1` output (it can hold prompt text) |
| `findings.json` and `report.html` inside your security team (masks and keyed hashes, but user names and emails) | Any prompt text |
