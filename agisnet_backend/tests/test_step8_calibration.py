"""Step 8: the calibration framework. Every expected number is computed BY HAND from tiny fixtures, never from the system.

These tests prove the plumbing is right and honest (withholds, says 'not calibrated', never applies anything). They do not, and
cannot, say how accurate AgisNet is: no real labelled dataset has been run.
"""
import ast
import json
import math
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agisnet.evaluation import (DatasetError, build_report, confusion, load_dataset, rate, roc_auc, score_bands, score_examples, sweep_config,
                                wilson_interval)
from agisnet.evaluation.dataset import LabelledExample
from agisnet.evaluation.metrics import f1
from agisnet.evaluation.report import NOTICE, SWEEPABLE
from agisnet.scoring import ScoringConfig
from agisnet.tools import calibrate

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "agisnet/evaluation"
SAMPLE = ROOT / "calibration/example_SYNTHETIC.jsonl"


def jl(tmp_path, rows, name="d.jsonl"):
    p = tmp_path / name
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return p


def eng(i, label, listed=False, **kw):
    st = [{"provider": "web_risk", "verdict": "listed" if listed else "not_listed"}, {"provider": "urlhaus", "verdict": "not_listed"}]
    sg = [{"source": "web_risk", "category": "phishing", "code": "WEB_RISK_LISTED", "strength": 1.0}] if listed else []
    return {"id": i, "label": label, "has_url": True, "signals": sg, "statuses": st, **kw}


# ======================================================================== metrics: hand-computed
def test_confusion_and_rates_match_hand_calculation():
    c = confusion([True, True, True, False, False, False, False], [True, True, False, True, False, False, False])
    assert (c.tp, c.fn, c.fp, c.tn, c.n) == (2, 1, 1, 3, 7)
    d = c.as_dict()
    assert d["precision"] == pytest.approx(2 / 3) and d["recall"] == pytest.approx(2 / 3)
    assert d["false_positive_rate"] == pytest.approx(1 / 4) and d["f1"] == pytest.approx(2 / 3) and d["accuracy"] == pytest.approx(5 / 7)


def test_undefined_rates_are_none_never_zero():
    assert rate(0, 0) is None and wilson_interval(0, 0) is None
    c = confusion([False, False], [False, False])          # nothing malicious, nothing flagged
    d = c.as_dict()
    assert d["precision"] is None and d["recall"] is None and d["f1"] is None and d["false_positive_rate"] == 0.0
    assert roc_auc([1, 2], [True, True]) is None and roc_auc([1, 2], [False, False]) is None


def test_wilson_interval_matches_published_values():
    lo, hi = wilson_interval(8, 10)
    assert lo == pytest.approx(0.4902, abs=1e-4) and hi == pytest.approx(0.9433, abs=1e-4)
    lo, hi = wilson_interval(0, 10)
    assert lo == 0.0 and hi == pytest.approx(3.841459 / 13.841459, abs=1e-4)
    lo, hi = wilson_interval(10, 10)
    assert hi == pytest.approx(1.0, abs=1e-12) and lo == pytest.approx(1 - 3.841459 / 13.841459, abs=1e-4)
    assert wilson_interval(11, 10) is None and wilson_interval(-1, 10) is None


def test_small_samples_have_wide_intervals_and_large_ones_narrow():
    w_small, w_big = wilson_interval(5, 5), wilson_interval(500, 500)
    assert (w_small[1] - w_small[0]) > 0.4 > (w_big[1] - w_big[0])


def test_roc_auc_by_hand():
    assert roc_auc([90, 80, 70, 60, 50], [True, True, False, True, False]) == pytest.approx(5 / 6)
    assert roc_auc([1, 2, 3, 4], [False, False, True, True]) == 1.0
    assert roc_auc([4, 3, 2, 1], [False, False, True, True]) == 0.0
    assert roc_auc([5, 5, 5, 5], [True, False, True, False]) == 0.5          # ties count half


def test_score_bands_by_hand():
    rows = score_bands([5, 20, 35, 70], [False, False, True, True], [0, 30, 65, 101])
    assert [(r["n"], r["malicious"]) for r in rows] == [(2, 0), (1, 1), (1, 1)]
    assert rows[0]["malicious_share"] == 0.0 and rows[1]["malicious_share"] == 1.0
    assert score_bands([], [], [0, 50, 101])[0]["malicious_share"] is None


def test_confusion_rejects_mismatched_lengths():
    with pytest.raises(ValueError):
        confusion([True], [True, False])


# ======================================================================== dataset loader: strict and private
def test_loader_reads_both_modes_and_hashes_the_file(tmp_path):
    p = jl(tmp_path, [eng("a1", "malicious", listed=True), {"id": "a2", "label": "benign", "text": "see you at lunch"}])
    ex, digest = load_dataset(p)
    assert [e.id for e in ex] == ["a1", "a2"] and len(digest) == 64
    assert load_dataset(p)[1] == digest


def test_bundled_synthetic_example_loads():
    ex, _ = load_dataset(SAMPLE)
    assert len(ex) == 8 and all(e.id.startswith("syn_") for e in ex)


@pytest.mark.parametrize("row", [
    {"id": "x", "label": "maybe", "has_url": False, "statuses": [{"provider": "urlhaus", "verdict": "not_listed"}]},      # label
    {"id": "bad id!", "label": "benign", "text": "hi"},                                                                      # id
    {"id": "x", "label": "benign", "text": "hi", "surprise": 1},                                                             # unknown field
    {"id": "x", "label": "benign", "has_url": True},                                                                          # no text, no statuses
    {"id": "x", "label": "benign", "category": "phishing", "text": "hi"},                                                     # category on benign
    {"id": "x", "label": "benign", "text": "hi", "has_url": True},                                                            # has_url with text
    {"id": "x", "label": "benign", "text": "hi", "signals": [{"source": "message_rules", "category": "phishing", "code": "X", "strength": 0.5}]},
    {"id": "x", "label": "benign", "text": "hi", "statuses": [{"provider": "message_rules", "verdict": "clean"}]},
    {"id": "x", "label": "benign", "has_url": False, "statuses": [{"provider": "urlhaus", "verdict": "invented"}]},          # bad verdict
    {"id": "x", "label": "benign", "text": "x" * 5001},                                                                       # too long
])
def test_loader_rejects_bad_rows_without_echoing_their_content(tmp_path, row):
    row = {**row}
    if "text" in row and len(row["text"]) < 100:
        row["text"] = "SECRETMESSAGE 482913"
    with pytest.raises(DatasetError) as e:
        load_dataset(jl(tmp_path, [row]))
    assert "line 1" in str(e.value) and "SECRETMESSAGE" not in str(e.value) and "482913" not in str(e.value)


def test_loader_rejects_duplicates_bad_json_non_utf8_empty_and_missing(tmp_path):
    with pytest.raises(DatasetError, match="duplicate"):
        load_dataset(jl(tmp_path, [eng("a", "benign"), eng("a", "malicious")]))
    p = tmp_path / "bad.jsonl"
    p.write_text('{"id": "a", "label": ', encoding="utf-8")
    with pytest.raises(DatasetError, match="line 1: not valid JSON"):
        load_dataset(p)
    p.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(DatasetError, match="UTF-8"):
        load_dataset(p)
    p.write_text("\n\n", encoding="utf-8")
    with pytest.raises(DatasetError, match="empty"):
        load_dataset(p)
    p.write_text("[1,2]\n", encoding="utf-8")
    with pytest.raises(DatasetError, match="not an object"):
        load_dataset(p)
    with pytest.raises(DatasetError, match="not found"):
        load_dataset(tmp_path / "nope.jsonl")


def test_example_repr_never_shows_text_or_sender():
    ex = LabelledExample(id="a", label="benign", text="PRIVATE-TEXT 482913", sender="+919812345678")
    assert "PRIVATE" not in repr(ex) + str(ex) and "482913" not in repr(ex) and "9198" not in repr(ex)


# ======================================================================== scoring runner
def test_runner_scores_the_same_way_the_engine_does_and_is_deterministic(tmp_path):
    ex, _ = load_dataset(SAMPLE)
    a, b = score_examples(ex), score_examples(ex)
    assert a == b
    by = {s.id: s for s in a}
    assert by["syn_m01"].score >= 65 and by["syn_m01"].level.value == "high"          # Web Risk listing floor
    assert by["syn_b03"].score == 30 and by["syn_b03"].level.value == "medium"          # providers down: fail-closed link floor
    assert by["syn_b01"].level.value == "low" and by["syn_t02"].level.value == "low"
    assert by["syn_t01"].score >= 40                                                    # OTP request floor, from the real rules
    assert all(not hasattr(s, "text") for s in a)


# ======================================================================== report honesty
def many(n_mal, n_ben):
    rows = [eng(f"m{i}", "malicious", listed=(i % 2 == 0), category="phishing") for i in range(n_mal)]
    rows += [eng(f"b{i}", "benign") for i in range(n_ben)]
    return rows


def test_metrics_are_withheld_when_there_is_too_little_data(tmp_path):
    ex, d = load_dataset(jl(tmp_path, many(5, 5)))
    r = build_report(ex, dataset_sha256=d)
    assert r["status"] == "INSUFFICIENT_DATA_METRICS_WITHHELD" and r["metrics"] is None and r["calibrated"] is False
    assert r["sufficiency"]["ok"] is False and r["recommendation"] is None and r["applied"] is False and r["notice"] == NOTICE
    flat = json.dumps(r)
    assert '"recall"' not in flat and '"precision"' not in flat and '"f1"' not in flat


def test_one_class_short_is_still_withheld(tmp_path):
    ex, _ = load_dataset(jl(tmp_path, many(250, 20)))
    assert build_report(ex)["metrics"] is None
    assert build_report(ex, min_per_class=20)["metrics"] is not None


def test_allow_small_is_stamped_as_a_pipeline_check_not_an_accuracy_claim(tmp_path):
    ex, _ = load_dataset(jl(tmp_path, many(5, 5)))
    r = build_report(ex, allow_small=True)
    assert r["status"] == "PIPELINE_CHECK_ONLY_NOT_AN_ACCURACY_CLAIM" and r["calibrated"] is False and r["recommendation"] is None
    assert r["metrics"]["medium_or_higher"]["n"] == 10


def test_report_numbers_match_a_hand_count(tmp_path):
    # 4 malicious: 2 listed (flagged High), 2 unlisted with every provider answering not_listed (Low -> missed)
    # 4 benign, all not_listed (Low). Hand count at Medium-or-higher: tp=2 fn=2 fp=0 tn=4
    rows = [eng(f"m{i}", "malicious", listed=(i < 2), category="phishing") for i in range(4)] + [eng(f"b{i}", "benign") for i in range(4)]
    ex, _ = load_dataset(jl(tmp_path, rows))
    m = build_report(ex, min_per_class=4)["metrics"]
    mh = m["medium_or_higher"]
    assert (mh["tp"], mh["fn"], mh["fp"], mh["tn"]) == (2, 2, 0, 4)
    assert mh["recall"] == 0.5 and mh["precision"] == 1.0 and mh["false_positive_rate"] == 0.0
    assert mh["recall_ci95"][0] < 0.5 < mh["recall_ci95"][1]
    assert m["errors_at_medium_or_higher"]["false_negative_ids"] == ["m2", "m3"] and m["errors_at_medium_or_higher"]["false_positive_ids"] == []
    # AUC by hand: 2 listed malicious score above all 4 benign (2 x 4 wins); the 2 unlisted malicious tie with the benign (2 x 4 half-wins)
    # = (8 + 4) / (4 x 4) = 0.75
    assert m["high_only"]["tp"] == 2 and m["roc_auc"] == pytest.approx(0.75)
    assert mh["by_category"]["phishing"]["enough_data"] is False and mh["by_category"]["phishing"]["recall"] is None   # 4 < 30: no per-category rate


def test_report_lists_ids_and_codes_only_never_text(tmp_path):
    rows = [{"id": "t1", "label": "malicious", "category": "impersonation",
             "text": "SECRETTEXT Share the OTP 482913 now your SBI account is blocked"}, {"id": "t2", "label": "benign", "text": "SECRETTEXT lunch?"}]
    ex, _ = load_dataset(jl(tmp_path, rows))
    blob = json.dumps(build_report(ex, allow_small=True))
    assert "SECRETTEXT" not in blob and "482913" not in blob and "SBI" not in blob


def test_report_is_deterministic_and_carries_the_config_fingerprint(tmp_path):
    ex, d = load_dataset(jl(tmp_path, many(6, 6)))
    a = json.dumps(build_report(ex, dataset_sha256=d, allow_small=True), sort_keys=True)
    b = json.dumps(build_report(ex, dataset_sha256=d, allow_small=True), sort_keys=True)
    assert a == b and ScoringConfig().model_dump_json() and "generated" not in a
    other = build_report(ex, ScoringConfig(url_unverified_floor=35), allow_small=True)["scoring_config"]["sha256"]
    assert other != json.loads(a)["scoring_config"]["sha256"]


def test_split_filter_and_bad_split(tmp_path):
    rows = [eng(f"d{i}", "benign", split="dev") for i in range(3)] + [eng(f"t{i}", "benign", split="test") for i in range(2)]
    ex, _ = load_dataset(jl(tmp_path, rows))
    assert build_report(ex, split="dev")["dataset"]["n"] == 3 and build_report(ex, split="test")["dataset"]["n"] == 2
    with pytest.raises(ValueError):
        build_report(ex, split="train")


def test_report_does_not_modify_the_default_config():
    before = ScoringConfig().model_dump_json()
    ex, _ = load_dataset(SAMPLE)
    build_report(ex, allow_small=True)
    sweep_config(ex, "ml_group_cap_points", [5, 10], allow_small=True)
    assert ScoringConfig().model_dump_json() == before
    assert (ScoringConfig().ml_group_cap_points, ScoringConfig().url_unverified_floor) == (25, 30)


# ======================================================================== sweeps
def test_sweep_never_applies_never_recommends_and_excludes_the_test_split(tmp_path):
    rows = many(6, 6)
    rows += [eng(f"x{i}", "malicious", listed=True, split="test") for i in range(5)]
    ex, _ = load_dataset(jl(tmp_path, rows))
    s = sweep_config(ex, "url_unverified_floor", [20, 30, 40], allow_small=True)
    assert s["applied"] is False and s["recommendation"] is None and s["test_split_excluded"] is True and s["examples_used"] == 12
    assert [r["value"] for r in s["results"]] == [20, 30, 40] and all(r["status"] == "evaluated" for r in s["results"])
    assert "best" not in json.dumps(s).lower() and "optimal" not in json.dumps(s).lower()


def test_sweep_rejects_invalid_values_without_crashing_or_echoing(tmp_path):
    ex, _ = load_dataset(SAMPLE)
    s = sweep_config(ex, "ml_group_cap_points", [10, 65, 90], allow_small=True)
    status = {r["value"]: r["status"] for r in s["results"]}
    assert status == {10: "evaluated", 65: "rejected_by_config_validation", 90: "rejected_by_config_validation"}   # cap must stay below High


def test_sweep_values_actually_change_the_outcome():
    ex, _ = load_dataset(SAMPLE)
    s = sweep_config(ex, "url_unverified_floor", [0, 70], allow_small=True)
    lo, hi = (r["medium_or_higher"] for r in s["results"])
    assert hi["fp"] > lo["fp"]                                       # a higher fail-closed floor warns about more benign examples


def test_sweep_floor_addressing_and_guards():
    ex, _ = load_dataset(SAMPLE)
    assert sweep_config(ex, "floor:OTP_SHARING_REQUEST", [30, 40, 60], allow_small=True)["results"][0]["status"] == "evaluated"
    for bad in ("floor:NOT_A_CODE", "version", "sources", "not_a_field", "code_weight_multipliers"):
        with pytest.raises(ValueError):
            sweep_config(ex, bad, [1])
    with pytest.raises(ValueError):
        sweep_config(ex, "url_unverified_floor", [])
    with pytest.raises(ValueError):
        sweep_config(ex, "url_unverified_floor", list(range(51)))
    only_test = [e for e in ex]
    only_test = [LabelledExample(**{**e.model_dump(), "split": "test"}) for e in only_test]
    with pytest.raises(ValueError, match="non-test"):
        sweep_config(only_test, "url_unverified_floor", [30])


def test_sweep_metrics_withheld_without_enough_data():
    ex, _ = load_dataset(SAMPLE)
    s = sweep_config(ex, "url_unverified_floor", [30])
    assert s["results"][0]["sufficiency_ok"] is False and s["results"][0]["metrics"] is None and "medium_or_higher" not in s["results"][0]


def test_sweepable_fields_are_real_scalar_config_fields():
    fields = ScoringConfig.model_fields
    assert SWEEPABLE <= set(fields) and not ({"sources", "min_risk_floors", "version", "code_weight_multipliers"} & SWEEPABLE)


# ======================================================================== CLI
def run_cli(args, capsys):
    rc = calibrate.main(args)
    out = capsys.readouterr()
    return rc, out.out, out.err


def test_cli_withholds_metrics_on_small_data_and_changes_nothing(tmp_path, capsys):
    before = (ROOT / "agisnet/scoring/config.py").read_bytes()
    rc, out, err = run_cli(["--dataset", str(SAMPLE)], capsys)
    assert rc == 0 and "INSUFFICIENT_DATA_METRICS_WITHHELD" in out and "metrics withheld" in out and "nothing was changed" in out
    assert "recall" not in out and "precision" not in out
    assert (ROOT / "agisnet/scoring/config.py").read_bytes() == before


def test_cli_writes_a_report_and_allow_small_is_labelled(tmp_path, capsys):
    out_file = tmp_path / "r.json"
    rc, out, _ = run_cli(["--dataset", str(SAMPLE), "--allow-small", "--out", str(out_file), "--sweep", "ml_group_cap_points=10,20"], capsys)
    rep = json.loads(out_file.read_text())
    assert rc == 0 and rep["status"].startswith("PIPELINE_CHECK_ONLY") and rep["sweep"]["applied"] is False and rep["recommendation"] is None


def test_cli_errors_are_clean_and_never_show_content(tmp_path, capsys):
    bad = jl(tmp_path, [{"id": "a", "label": "benign", "text": "SECRETMESSAGE", "oops": 1}])
    rc, out, err = run_cli(["--dataset", str(bad)], capsys)
    assert rc == 2 and "line 1" in err and "SECRETMESSAGE" not in err + out
    assert run_cli(["--dataset", str(tmp_path / "missing.jsonl")], capsys)[0] == 2
    assert run_cli(["--dataset", str(SAMPLE), "--min-per-class", "0"], capsys)[0] == 2
    assert run_cli(["--dataset", str(SAMPLE), "--sweep", "not_a_field=1"], capsys)[0] == 2
    assert run_cli(["--dataset", str(SAMPLE), "--out", str(SAMPLE)], capsys)[0] == 2
    with pytest.raises(SystemExit):
        calibrate.main(["--dataset", str(SAMPLE), "--sweep", "ml_group_cap_points=abc"])


# ======================================================================== static hygiene
def _imports(p):
    out = set()
    for n in ast.walk(ast.parse(p.read_text())):
        if isinstance(n, ast.Import):
            out |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            out.add(n.module)
    return out


def test_evaluation_package_is_offline_and_model_free():
    banned = {"urllib.request", "http.client", "socket", "requests", "httpx", "aiohttp", "fastapi", "starlette", "uvicorn", "sklearn", "numpy",
              "pandas", "scipy", "joblib", "pickle", "torch", "subprocess", "ssl"}
    for p in list(EVAL.glob("*.py")) + [ROOT / "agisnet/tools/calibrate.py"]:
        assert not (_imports(p) & banned), p


def test_evaluation_never_writes_config_or_logs_and_cannot_edit_source():
    for p in EVAL.glob("*.py"):
        src = p.read_text()
        assert "write_text" not in src and "write_bytes" not in src and "open(" not in src.replace("urlopen", ""), p
        assert "import logging" not in src and "getLogger" not in src and "print(" not in src, p
    assert "write_text" in (ROOT / "agisnet/tools/calibrate.py").read_text()             # only the CLI writes, and only --out


def test_framework_leaves_scoring_defaults_exactly_as_they_were():
    c = ScoringConfig()
    assert (c.medium_min, c.high_min, c.ml_group_cap_points, c.url_unverified_floor) == (30, 65, 25, 30)
    assert math.isclose(c.ti_correlation_discount, 0.3) and c.min_risk_floors["OTP_SHARING_REQUEST"] == 40


def test_gitignore_protects_private_calibration_data():
    g = (ROOT / ".gitignore").read_text()
    assert "calibration/private/" in g and "*.private.jsonl" in g


def test_synthetic_example_is_marked_synthetic():
    assert "SYNTHETIC" in SAMPLE.name and all(json.loads(l)["id"].startswith("syn_") for l in SAMPLE.read_text().splitlines() if l)
    assert "NOT CALIBRATED" in (ROOT / "calibration/README.md").read_text()


def test_module_entry_point_runs(tmp_path):
    child_env = {**os.environ, "PYTHONPATH": str(ROOT)}
    out = subprocess.run([sys.executable, "-m", "agisnet.tools.calibrate", "--dataset", str(SAMPLE)], cwd=ROOT, capture_output=True, text=True,
                         env=child_env)
    assert out.returncode == 0 and "metrics withheld" in out.stdout, out.stderr[-300:]
