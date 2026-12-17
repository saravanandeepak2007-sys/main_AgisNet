"""Score-calibration framework (Step 8). OFFLINE and REPORT-ONLY.

* It reads a labelled dataset from a local file you provide. No network, no ML model, no API calls.
* It runs the existing Step 2 engine (and, for text examples, the Step 3 + Step 6 analyzers) over those examples.
* It reports counts and metrics, with confidence intervals, and WITHHOLDS the metrics when there is too little data.
* It never changes, writes or recommends a weight, threshold or floor. A human reads the report and edits ScoringConfig.
* It never prints, logs or stores message text. Reports hold ids and numbers only.

No accuracy, precision, recall or F1 figure exists until a real labelled dataset has been run through it.
"""
from .dataset import DatasetError, LabelledExample, load_dataset
from .metrics import Confusion, confusion, rate, roc_auc, score_bands, wilson_interval
from .report import REPORT_SCHEMA, build_report, sweep_config
from .runner import ScoredExample, score_examples

__all__ = ["Confusion", "DatasetError", "LabelledExample", "REPORT_SCHEMA", "ScoredExample", "build_report", "confusion", "load_dataset",
           "rate", "roc_auc", "score_bands", "score_examples", "sweep_config", "wilson_interval"]
