# Changelog

All notable changes. Back to the [README](README.md).

## Stability

From 1.0.0, AgenScan follows [semantic versioning](https://semver.org/) for the
stable surfaces below.

Version strings: a final version is the same in all three places (PyPI `1.0.0`,
image tag `1.0.0`, git tag `v1.0.0`). A release candidate is `1.0.0rc1` on PyPI,
`1.0.0-rc1` as an image tag and `v1.0.0rc1` as a git tag.


| Surface | Patch (1.0.x) | Minor (1.x.0) | Major (x.0.0) |
|---|---|---|---|
| CLI commands and flags | No change | New flags only | Can remove or change |
| Exit codes | No change | No change | Can change |
| `findings.json` (`schema_version: 2`) | No change | New keys only | New `schema_version` |
| Detection rules | Fixes | New rules, new detectors | Can remove |
| Local model | Same model | Can pin a new model | Can pin a new model |
| Risk score weights | No change | Can change, with a note here | Can change |

Each core release accepts one exact local model, pinned by hash. A new model
always comes with a new core version. Report text and layout can change in any
release: parse `findings.json`, not the HTML.

## [Unreleased]

- Add a line here in each pull request.

## [1.0.0] — 2026-12-14

The first public release. The same code and model weights as 1.0.0rc1, under
the final version: image tags `1.0.0` and `latest`, PyPI `agenscan 1.0.0` and
`agenscan-model 1.0.0`. The local model labels were checked on synthetic data
(`gate_set: synthetic` in its model card): treat model findings as leads to
review.

## [1.0.0rc1] — 2026-12-14

First 1.0 release candidate.

- Scan on your computer: Docker image (`frontegg/agen-scan`, `linux/amd64` and
  `linux/arm64`) and PyPI wheels (`agenscan`, `agenscan-model`).
- Inputs: the Claude export (organization data export), Claude Enterprise Compliance API
  (`fetch-claude`, `scan --fetch-claude`), ChatGPT data export, device
  collector for Claude Code and Codex.
- Detection: open rules, plus a local model (`agenscan-model 1.0.0rc1`, numpy,
  one CPU core) in place of Ollama.
- Egress guard during the scan (exit 4), optional `--isolate`.
- Report: CISO dashboard with drill-downs from each count to its findings,
  `report.md`, `findings.json` schema 2, optional forensic lab.

## Upgrade from 0.1

Version 0.1 ran the scan in Docker with Ollama and a qwen2.5 model on a sealed
network. 1.0 removes Ollama. 0.1 is not supported, and its network path is not
covered by the egress guard.

| You use | What changes | What to do |
|---|---|---|
| Clone + `./agen-scan` | The scan runs on this computer with `python3` (or `AGEN_SCAN_PYTHON`), no Docker. It needs `agenscan[model]` for that Python, or `--model off`. | **Before** `git pull`: `docker compose down -v --remove-orphans`. If you already pulled: `docker compose down --remove-orphans; docker volume rm agen-scan_models; docker network rm agen-scan_sealed; docker rmi ollama/ollama`. |
| Clone + `docker compose` | The published image, with `network_mode: none` | The same cleanup, then `docker compose pull scan`. The old `agen-scan:local` image runs 0.1 code. |
| `./agen-scan` with an old Python | Exit 2 before step 1: `agen-scan needs Python 3.11 or later` | Set `AGEN_SCAN_PYTHON` to Python 3.11 or later |
| Scripts with `--llm`, `--model NAME`, `--llm-max`, `--ollama-url` | Exit 2 with a message | Use `--model on` or `--model off` |
| Readers of `findings.json` | `schema_version: 2` | See below |

`findings.json` schema 2:

- The `model` block is new. `eligible`, `classified`, `invalid`, `flagged`,
  `context_overflow` and `model.model` are removed. `errors` counts user
  messages.
- `summary.by_category` holds all 10 categories with `state`, `detectors` and
  `reason`, and `worst: null` for a row with no finding.
- Each finding has `score` (`null` for a rule finding).
- `findings` holds all findings. `html_findings_omitted` (was
  `findings_omitted`) counts only the findings that the HTML leaves out.
- Risk scores of 0.1 and 1.0 cannot be compared.

[Unreleased]: https://github.com/frontegg/agen-scan/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/frontegg/agen-scan/compare/v1.0.0rc1...v1.0.0
[1.0.0rc1]: https://github.com/frontegg/agen-scan/compare/v0.1.0...v1.0.0rc1
