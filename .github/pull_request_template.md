## What and why

<!-- One or two sentences. Link the issue. -->

## Checklist

- [ ] No real data: fixtures are synthetic (`tests/synthetic.py`). No export, manifest, report or key is in the change.
- [ ] Tests added or changed, and `python3 -m unittest discover -s tests -t .` passes.
- [ ] The README or the page in `docs/` that the change touches is updated.
- [ ] A line is added under "Unreleased" in `CHANGELOG.md`.
- [ ] Flags, exit codes and `findings.json` change only as the stability table in `CHANGELOG.md` allows.
- [ ] Text from an input is escaped. No script is added to a report page.
