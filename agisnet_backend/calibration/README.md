# Calibration data format (Step 8)

**Status: NOT CALIBRATED.** No labelled dataset has been run. No accuracy, precision, recall or F1 number exists for AgisNet. The
framework below is ready for the day one does. `example_SYNTHETIC.jsonl` is eight invented lines that exercise the plumbing; running it
says nothing about how well the system works.

## Run it (offline; reads one file; changes nothing)
```powershell
python -m agisnet.tools.calibrate --dataset calibration\private\labelled.jsonl --out calibration\private\report.json
python -m agisnet.tools.calibrate --dataset calibration\private\labelled.jsonl --sweep ml_group_cap_points=10,15,20,25
python -m agisnet.tools.calibrate --dataset calibration\example_SYNTHETIC.jsonl --allow-small   # plumbing check only
```
Metrics are **withheld** until each class has at least 200 examples (`--min-per-class`). `--allow-small` shows them but stamps the report
`PIPELINE_CHECK_ONLY_NOT_AN_ACCURACY_CLAIM`. Sweeps use only non-`test` examples, never write a config, and never name a best value.

## One JSON object per line
| field | notes |
|---|---|
| `id` | required, unique, `A-Za-z0-9_.-` up to 64 chars. Use a hash or a counter, never a phone number or a name |
| `label` | `"malicious"` or `"benign"` (malicious is the positive class) |
| `category` | optional, malicious only: one of the Step 2 risk categories |
| `split` | optional `"dev"` or `"test"`. Tune on `dev`, report on `test`, never tune on `test` |
| **engine inputs** | `has_url` (bool), `signals` (Step 2 `Signal` objects), `statuses` (Step 2 `ProviderStatus`). No message text needed |
| **or message text** | `text`, optional `kind` (`sms`/`email`/`text`) and `sender`. Local rules run on it. May also carry recorded threat-intel `signals`/`statuses` (never `message_rules`) |

Prefer engine-input examples: they hold no message content. Text examples are processed in memory only, never printed, logged or put in a report.

## Rules for building a real dataset (read before you collect anything)
1. **Keep real messages out of git.** Put them under `calibration/private/` (ignored by `.gitignore`).
2. **Both classes, real mix.** The SMS data you hold has scams only. Calibration needs genuine legitimate messages too (bank alerts, OTPs, delivery notices), or false-positive rates cannot be measured.
3. **Remove near-duplicates before splitting** and split by sender or campaign, not at random, or `test` will look better than reality.
4. **Provider answers must be recorded at collection time.** A listing today may not exist tomorrow; do not re-query old messages and call that ground truth.
5. **Label by a rule written down first**, and have a second person label a sample. Report their disagreement.
6. **Mind the base rate.** If real traffic is 1% scams, precision on a 50/50 test set will look far better than it will in use.
7. Review the report, decide on purpose, edit `ScoringConfig` by hand, and re-run the full tests. Nothing here edits it for you.
