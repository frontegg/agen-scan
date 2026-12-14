# Training the AgenScan model (box only)

The training pipeline runs on the training box. It needs model2vec and torch. The core package does not.
Nothing here is part of the installed wheel.

## Files

- `generate.py`: port of the spike data generator. It calls `claude -p`. The label definitions come from `categories.json`.
- `train.py`: port of the spike trainer (model A). It trains, tunes the thresholds, scores and builds the package.
- `build_model_package.py`: builds the package folder from the model2vec output (stdlib only).
- `requirements.txt`: the training venv, pinned with hashes.
- `tests/test_train_smoke.py`: box-only smoke test. It skips when model2vec is not installed.

## Steps

1. Make the venv: `python3 -m venv .venv && .venv/bin/pip install --require-hashes -r training/requirements.txt`.
2. Get the data. Download the release asset `agenscan-synthetic-2026-12-04.tar.gz` (synthetic prompts and CUAD chunks) from the [training-data-2026-12-04](https://github.com/frontegg/agen-scan/releases/tag/training-data-2026-12-04) pre-release
   and unpack it into one folder `DATA`. SHA-256 of the asset:
   `43b61a32ec1d44f95498ea9d2d6eb18530ea3d0e8d4cae489c853d4ea094f556`.
   The data is not in git (push protection). `DATA` holds `gen/train/*.json`, `gen/test/*.json`, `data/cuad_train.json`, `data/cuad_test.json`.
3. Set `HF_HOME` to a folder that holds the base model (or let it download). The base is
   `minishlab/potion-base-8M` at revision `bf8b056651a2c21b8d2565580b8569da283cab23`.
   `train.py` checks the SHA-256 of `model.safetensors`, `tokenizer.json` and `config.json`.
4. Train: `.venv/bin/python3 -m training.train --data DATA --out OUT --version 1.0.0rc1`.
   `OUT/raw/` keeps the model2vec folder. `OUT/package/` is the package (8 files). `OUT/results.json` has the scores.
   A label is `covered` only when it passed the gate on the test split (P >= 0.80 and R >= 0.60).
   Do not build into a folder that a scan reads at the same time: the scan fails closed (it checks every hash).
   If a build is killed, the next build puts the old package back first and says so.
5. Smoke test: `.venv/bin/python3 -m unittest -v training.tests.test_train_smoke`.

To make new data, run `python3 -m training.generate train` and `python3 -m training.generate test`.

## 1.0.0

The rc1 weights under the final version: only the `MANIFEST.json` version, `__init__.__version__` and the
model card title changed. Gate set: `synthetic`, as rc1.

- Manifest SHA-256: `cb2688230fbf5029ecc952013f313ac00b1a24b811c770903b335c3b494699a7`

## rc1 (1.0.0rc1)

Trained once. Nobody retrains rc1. A rebuild of the same weights with another `chunk` is allowed.

- Manifest SHA-256: `f27de70fb643a629d96e733c3049203efb1adb2871836333fb86bae5a620d165`
- Seeds: numpy `0`, random `42`, torch `42`. The numpy seed also makes the train/dev split.
- Library versions: model2vec 0.12.0, torch 2.15.0, numpy 2.5.5, Python 3.12.3.
- Gate set: `synthetic`. Macro F1 on the synthetic test split: 0.78. Credentials is `not_covered` (the rules find it).
- The pin is `PINNED_MANIFEST` in `agenscan/classifier.py`.

The package lives on the box in `PRDs/agen-scan/model-candidate/package/`. Copy it once to `~/agen-demo/model-rc1/`
on the Mac, then check that the SHA-256 of `MANIFEST.json` is the value above.
