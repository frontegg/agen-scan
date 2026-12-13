# Contributing

Thank you for helping. Back to the [README](README.md).

## Questions, bugs and ideas

- Open an issue: https://github.com/frontegg/agen-scan/issues. For a bug, use
  the bug report form: it follows the checklist in
  [docs/troubleshooting.md](docs/troubleshooting.md#report-a-bug). For a
  question or an idea, use the question or feature form.
- Everyone follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- Security problems: never in an issue. See [SECURITY.md](SECURITY.md).
- Never attach prompt text, an export, an API dump folder, a bundle or a
  forensic page. Use `agen-scan inspect` output to describe an export.

## Send a change

1. Open an issue first for a change larger than a small fix.
2. Fork the repository and make a branch.
3. Make the change, with tests.
4. Run the tests with Python 3.11 or later (no network, no Docker needed):

   ```sh
   python3 -m unittest discover -s tests -t .
   ```

5. Update the README or the page in `docs/` that the change touches, and add a
   line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).
6. Open a pull request and fill in its checklist. CI runs all tests on Linux
   and macOS, and a subset (the local model and the egress guard) on Windows.

By sending a pull request, you agree that your contribution is licensed under
the [Apache-2.0 License](LICENSE).

## Rules for a change

- **No real data in the repository.** Fixtures are synthetic: use
  `tests/synthetic.py`. `.gitignore` blocks ZIP files, manifests, reports and
  the `input` folder. Keep real input and reports outside the clone.
- The core package uses the standard library only. numpy is allowed only in the
  `model` extra and is imported only by `agenscan/classifier.py`. torch and
  model2vec are allowed only in `training/`. Use no AI service.
- Text from an input is untrusted. Escape it. Add no script to a report page.
- A new reader counts what it skips and what it does not recognize. An unknown
  shape stops the scan.
- Keep the stability promise in [CHANGELOG.md](CHANGELOG.md): flags, exit codes
  and `findings.json` change only as it allows.

More on the code: [docs/development.md](docs/development.md).
