# Development

How the code is laid out, how to test it, what is tested, and how the image is
built. Back to the [README](../README.md). To send a change, read
[CONTRIBUTING.md](../CONTRIBUTING.md).

- [Set up](#set-up)
- [Repository layout](#repository-layout)
- [How it works](#how-it-works)
- [Local model from a clone](#local-model-from-a-clone)
- [How the image is built](#how-the-image-is-built)
- [What is tested](#what-is-tested)
- [Release checklist](#release-checklist)

## Set up

Python 3.11 or later. The core uses the standard library only.

```sh
git clone https://github.com/frontegg/agen-scan.git && cd agen-scan
python3 -m unittest discover -s tests -t .                      # all tests, no network, no Docker
python3 -m tests.synthetic --out demo --size 2000               # synthetic Claude and ChatGPT exports
python3 -m agenscan scan --claude-export demo/claude-export.zip --model off --out report
docker build -t agen-scan:dev .                                 # no model: scan with --model off
docker run --rm --network none agen-scan:dev --version
```

## Repository layout

| Path | What it is |
|---|---|
| `pyproject.toml`, `LICENSE` | Package `agenscan` (command `agen-scan`), Apache-2.0 License |
| `.github/workflows/test.yml` | CI: unit tests on Linux, macOS and Windows, and the wheel check |
| `.github/workflows/image.yml` | The image for `linux/amd64` and `linux/arm64`, `sha-<12>` tags, release tags, provenance attestation |
| `.github/workflows/release.yml` | Publishes the `agenscan` and `agenscan-model` wheels to PyPI |
| `agen-scan` | Shell wrapper: from the export manifest to the report |
| `Dockerfile`, `docker-compose.yml` | The image; the `scan`, `inspect` and `fetch` services |
| `agenscan/__main__.py` | Command line: `scan`, `inspect`, `fetch-export`, `fetch-claude` |
| `agenscan/records.py` | The normalized `Record` and the read statistics |
| `agenscan/readers/` | `claude_export`, `claude_api_dump`, `chatgpt_export`, `device_bundle`, the shared block parser |
| `agenscan/export_fetch.py` | Reads the export manifest and gets the ZIP parts through the browser |
| `agenscan/claude_api.py` | The Compliance API fetch |
| `agenscan/rules.py` | The detection rules, masks and the placeholder filter |
| `agenscan/classifier.py`, `agenscan/wordpiece.py` | The local model: integrity check, tokenizer, scoring |
| `agenscan/egress.py` | The egress guard |
| `agenscan/analyze.py` | Findings, connectors, hosts, summaries, risk score |
| `agenscan/remediation.py` | The fixed remediation playbook |
| `agenscan/branding.py` | The vendor link and the mapping from a finding to a product module (`plan[].module` in `findings.json`) |
| `agenscan/report.py` | `report.html`, `report.md`, `findings.json` |
| `agenscan/forensic.py` | The forensic lab pages |
| `agenscan/shape.py` | `inspect` |
| `collector/` | `collect.sh` (macOS, Linux), `collect.ps1` (Windows), `mcp_inventory.py` |
| `packaging/agenscan-model/` | The `agenscan-model` package. The model files are built, not committed. |
| `training/` | Labelling, training and evaluation tools for the local model. Not in the wheel. |
| `tests/` | Unit and end-to-end tests on synthetic data only. `tests/synthetic.py` writes the synthetic world and runs the mock Compliance API. |

## How it works

```mermaid
flowchart LR
  M[Export manifest JSON] --> F[fetch-export<br/>browser download of the ZIP parts]
  K[Compliance API] --> FC[fetch-claude]
  F --> I[(input folder<br/>ZIP parts, bundles, API dump)]
  FC --> I
  subgraph scan[The scan, on this computer, egress guard on]
    I --> R[Readers<br/>one Record for each message, file, tool call]
    R --> RU[Rules<br/>all records]
    R --> LM[Local model<br/>user messages]
    RU --> A[Analysis<br/>findings, connectors, hosts, risk score]
    LM --> A
    A --> REP[report.html, report.md, findings.json]
    A -. --forensic .-> LAB[forensic/ pages]
  end
```

1. **Get the data.** The fetch commands talk to claude.ai or the Compliance
   API. Nothing after this step needs the network.
2. **Read.** Each reader turns its input into the same `Record`. It counts what
   it skipped and what it did not recognize. An unknown shape stops the scan.
3. **Detect.** The rules run on every record that the organization sent. The
   local model reads every user message.
4. **Report.** Counts, masks and the plan go to the report. Plain text goes only
   to the forensic lab, and only with `--forensic`.

## Local model from a clone

The model files are not in git. A clone build has no model, so a scan from a
clone needs `--model off`, the published image, or the release wheel:

```sh
python3 -m venv ~/.venvs/agenscan                 # outside the clone
~/.venvs/agenscan/bin/pip install 'agenscan-model==<pinned version>' numpy
~/.venvs/agenscan/bin/pip install -e .
~/.venvs/agenscan/bin/agen-scan --version         # prints the agenscan-model line
```

The pinned version and hash are `PINNED_MANIFEST` in `agenscan/classifier.py`.
The first `pip install` works only once that `agenscan-model` version is on
PyPI (the release publishes it with `release.yml`, `stage=model`). Until then,
use `--model off` or the published image, which has the model inside.
A maintainer who builds a new model puts its files into
`packaging/agenscan-model/agenscan_model/` (ignored by git), runs the tools in
`training/`, and updates the pin.

## How the image is built

`image.yml` builds the core wheel and the `agenscan-model` wheel into
`dist-local/`, then runs `docker build` with `EXTRA=model` and `CORE_SPEC` set
to the core wheel. pip installs from `dist-local/` only (`PIP_NO_INDEX`); numpy
is the one download, pinned by hash in `docker/numpy-requirements.txt`. CI runs
a fixture scan with `--network none` on amd64, then publishes both platforms
with an attestation. To mirror the image into an internal registry, pull by
digest and push it; you do not need to rebuild it.

## What is tested

| Part | State |
|---|---|
| Rules, analysis, report, command line | Unit tests on synthetic data |
| Local model runtime | Unit tests with a small fixture model, with and without numpy. The release candidate was run on synthetic data and on one real export. |
| Egress guard | Unit tests for each blocked call, exit 4 with no report (also when code catches the error), fetch commands not blocked. Linux, macOS and Windows in CI. |
| Device collector (`collect.sh`), MCP inventory, device reader | Unit tests, and one real macOS device run as the user (not as root) |
| Docker scan (`--network none`) | End to end on synthetic data in CI |
| Organization export download (`fetch-export`) | Unit tests. A real manifest was read. **The browser download is not yet run end to end.** |
| Claude export reader | Unit tests, and one real Claude Team export in parts with 0 unrecognized items. `projects.json` is read; memories and the artifact list are not. |
| Forensic lab | Unit tests, and the same real export: links open the record with the match |
| Compliance API fetch and reader | A mock server built from the public docs, and end-to-end tests through the mock. **Not run against a live organization.** |
| ChatGPT export reader | Unit and end-to-end tests on a synthetic export built from the field names of open-source parsers. **Not run on a real export.** |
| `collect.ps1` (Windows) | Not tested on a Windows device. |
| End to end, every source | One seeded synthetic world as a Claude export, a ChatGPT export and the mock Compliance API. The command line finds exactly the planted rule findings for each source; no planted secret and no key reach an output file. |
| Label quality of the local model | **Checked on synthetic data only.** Treat model findings as leads to review. |
| Network monitor check of a full scan on each OS | **Not done yet.** |

## Release checklist

For maintainers. The image tag and the git tag are published once and never
move, so the order matters.

0. Before the first public release: make the repository public and change its
   description.
1. Merge every docs change for the release first. The release commit gets the
   image and the git tag `v<version>`, and the README links point at that tag.
2. Set `__version__` and the model pin. A final version needs a final model
   pin. A release candidate accepts an rc or a final pin.
3. Update the collector SHA-256 table in
   [reference.md](reference.md#device-collector):
   `shasum -a 256 collector/collect.sh collector/mcp_inventory.py collector/collect.ps1`.
4. Re-pin the rc1 strings to the new version. Set `V` (PyPI) and `T` (image
   tag), for example `V=1.0.0rc2 T=1.0.0-rc2` or `V=1.0.0 T=1.0.0`. `perl -pi`
   works on macOS and Linux. The substitutions run in this order (the git tag first):

   ```sh
   B=$(printf %s "$T" | sed 's/-/--/g')    # the shields.io badge writes - as --
   perl -pi -e "s/v1\.0\.0rc1/v$V/g; s/1\.0\.0--rc1/$B/g; s/1\.0\.0-rc1/$T/g; s/1\.0\.0rc1/$V/g" \
     README.md docs/reference.md docs/troubleshooting.md
   grep -n '1\.0\.0-\{0,2\}rc1' README.md docs/reference.md docs/troubleshooting.md   # must print nothing
   ```

   A new model pin also changes the 12-character manifest hash that
   `--version` prints: replace it in `README.md` and `docs/reference.md`.

   Update `SECURITY.md` and `CHANGELOG.md` by hand.
5. Merge the version change. `image.yml` waits for approval in the ghcr
   environment. The git tag `v<version>` does not exist yet.
6. Approve it. The workflow then claims the git tag `v<version>` and publishes
   `<tag>` (for example `1.0.0-rc1`) to Docker Hub and ghcr.io, with an
   attestation. Only a final version moves `latest`.
7. Make a draft GitHub release `v<version>` that holds one core wheel of this
   version and one model wheel (`release.yml` checks this), plus the README demo
   file: `python3 -m tests.synthetic --out demo`, then attach `demo/claude-export.zip`. The model wheel
   version is `PINNED_MANIFEST` in `agenscan/classifier.py`, not the core
   version. If that pinned model wheel is already on the target index, leave it
   out of the draft and skip `stage=model`: `stage=core` downloads it. Then run
   `release.yml` from main for each wheel, first `stage=model` (unless skipped), then
   `stage=core`: `gh workflow run release.yml --ref main -f sha=<release commit>
   -f draft=v<version> -f index=pypi -f stage=model`. Use `index=testpypi` for
   a trial run. Then publish the GitHub release `v<version>`: the README demo
   downloads `claude-export.zip` from it, and a draft's files are not public.
8. Check the result: `docker pull`, `gh attestation verify`, `--version`,
   `pipx install 'agenscan[model]==<version>'`, and the demo scan in the
   README.
9. Run a link check on `README.md` and `docs/` against the live tag before you
   announce the release.
10. Move main to the next development version.
