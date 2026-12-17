# URL ML integration plan (architecture only; ML stays DISABLED)

**Status:** no model is verified, loaded or run. The URL ML project's trained models, feature extractor and prediction code have never been uploaded. Nothing in the running backend (orchestrator, API) imports the code described here, and a test keeps it that way. The Enhancement phase has not started.

## What the existing audit says about the model (from your project reports; unverified here)

It learned URL *shape* rather than phishing (a trivial rule on the legitimate-URL shape scores 99.56%), about 72% recall on hard cases, and it misflags some legitimate sites. So a model score may only ever be **weak, capped evidence**: the Step 2 engine caps URL ML at 25 points and never lets it alone produce High. That cap is configurable and uncalibrated.

## Pieces that exist now (Step 9)

| Piece | Where | Purpose |
|---|---|---|
| Provider structure | `agisnet/providers/url_ml.py` (Step 4) | Decides statuses and signals. Fails closed. Runs a model only if a verifier **and** a runner factory are injected; configuration alone can never switch it on |
| `ModelManifest` | `agisnet/providers/url_ml_manifest.py` | A strict, reviewed description of one model release (hashes, feature order, class order, library versions, provenance, approval) |
| `ManifestVerifier` | same | Implements Step 4's `UrlModelVerifier`: checks the files on disk are exactly those the manifest names (SHA-256). Reads bytes to hash; **never deserialises** |
| `UrlFeatureExtractor` protocol | same | The parity contract for serving-time features |
| `ActivationEvidence`, `require_activation` | same | A closed gate: nine items, all `False`, nothing sets them |
| Template | `contracts/url_ml_manifest.TEMPLATE.json` | Placeholders only; it deliberately fails validation |

## Trust model

A manifest stored next to a model proves nothing: whoever can replace the model can replace the manifest. So the verifier needs `expected_manifest_sha256`, a hash **the operator records from a manifest they reviewed and keeps outside the model folder** (for example in the backend `.env`). Then: wrong manifest, wrong model file, wrong extractor file, a symlink, a path escape, an oversized file, or `approval: "unapproved"` all fail closed with a static reason code, and nothing from a file is ever echoed.

Joblib and pickle files can execute code when loaded. The hash check proves the file is the one you reviewed; it does not make an untrusted file safe. Only a model you trained and verified may ever be loaded.

## What the Enhancement phase must do, in order

1. **Get the artifacts**: models, `extract_url_features.py`, `predict_url.py`, `train_url_models.py`, the feature-spec JSON, metrics CSV, and the Python, scikit-learn, numpy and joblib versions used for training. Choose the Random Forest or Logistic Regression **from the metrics**.
2. **Confirm provenance with the owner** and fill the manifest from the real project. Record the manifest hash outside the folder.
3. **Extractor parity**: run the original extractor and the serving path on the same URLs. Resolve the trailing-slash mismatch (training URLs were bare `https://www.<host>`). Measure how Step 3 masking changes length, digit and special-character features. Do not reimplement the extractor.
4. **Pin the ML dependencies** to the training versions (`requirements-ml.txt`, optional, never required by Steps 1 to 9).
5. **Write the runner** (loads only after `ManifestVerifier` is ok; maps `predict_proba` through the manifest's `class_order` and `phishing_class`; returns 0..1 where higher means more phishing-like) and test it with the real model: class order, probability range, failure paths, no logging of URLs.
6. **Calibrate** the threshold and the probability-to-strength mapping, plus the ML cap, with the Step 8 framework on a labelled dataset that includes genuine legitimate URLs.
7. **Security review** of the load path, then an explicit owner decision recorded in `ActivationEvidence`.
8. Only then wire it in, through `require_activation`, as a **separate, reviewed change**. The public API reports `url_ml.enabled: false` until then, and when it changes the contract gains an additive field, not a breaking one.

## Rules that never change

- URL ML never runs on a `SKIPPED` URL, and only ever sees the Step 3 sanitised URL.
- Failure, unavailability or an invalid output is a failure status with **no signal**, never "legitimate".
- URL ML alone never produces High.
