"""Step 4 tests: structure + disabled/failure behaviour with FAKE verifier/runner objects.

These do NOT test the real model: no model is loaded, opened or executed anywhere in this file.
"""
import builtins
import logging
import math
from pathlib import Path

import pytest

from agisnet.analyzers.urls import UrlConfig, process_url
from agisnet.contracts import (
    AnalysisRequestContext as Ctx, ProviderVerdict as V, RiskCategory as C, RiskLevel as L, SignalSource as S,
)
from agisnet.providers import UrlMlConfig, UrlMlProvider, UrlMlState, resolve_model_dir
from agisnet.scoring import RiskEngine, ScoringConfig
from agisnet.tools.fake_signals import all_ti, rule, rules_ran_no_match, st, vt_flagged

URL = Ctx(has_url=True)


class Ok:
    ok, reason = True, "fake_ok"


class Bad:
    ok, reason = False, "fake_bad"


class FakeVerifier:
    def __init__(self, result=Ok, raises=False):
        self.result, self.raises, self.calls = result, raises, 0

    def verify(self, model_dir):
        self.calls += 1
        if self.raises:
            raise RuntimeError("boom")
        return self.result


class FakeRunner:
    def __init__(self, value=0.9, raises=False):
        self.value, self.raises, self.seen = value, raises, []

    def predict_phishing_probability(self, url):
        self.seen.append(url)
        if self.raises:
            raise ValueError("model exploded")
        return self.value


class Factory:
    def __init__(self, runner=None, raises=False):
        self.runner, self.raises, self.calls = runner or FakeRunner(), raises, 0

    def __call__(self, model_dir):
        self.calls += 1
        if self.raises:
            raise OSError("cannot load")
        return self.runner


@pytest.fixture
def model_dir(tmp_path):
    d = tmp_path / "models"
    d.mkdir()
    (d / "canary.joblib").write_bytes(b"CANARY-NOT-A-REAL-MODEL")
    return d


def provider(model_dir, *, enabled=True, verifier=None, factory=None, root=None, threshold=0.5):
    cfg = UrlMlConfig(enabled=enabled, model_dir=model_dir, ml_project_root=root, score_threshold=threshold)
    return UrlMlProvider(cfg, verifier, factory)


def ready(model_dir, value=0.9, **kw):
    runner = FakeRunner(value, **kw)
    fac = Factory(runner)
    return provider(model_dir, verifier=FakeVerifier(), factory=fac), runner, fac


def pu(url="https://a.com/x", **kw):
    return process_url(url, UrlConfig(**kw))


# ---------------------------------------------------------------- disabled / unconfigured / unverified
def test_default_provider_is_disabled_and_returns_not_configured_without_signal():
    p = UrlMlProvider()
    out = p.assess(pu())
    assert p.state() == UrlMlState.DISABLED
    assert out.status.provider == S.URL_ML and out.status.verdict == V.NOT_CONFIGURED and out.signals == []


@pytest.mark.parametrize("cfg_kwargs,state,detail", [
    (dict(enabled=False, model_dir=Path("x")), UrlMlState.DISABLED, "url_ml_disabled"),
    (dict(enabled=True, model_dir=None), UrlMlState.NO_MODEL_DIR, "url_ml_no_model_dir"),
])
def test_states_without_dir(cfg_kwargs, state, detail):
    p = UrlMlProvider(UrlMlConfig(**cfg_kwargs))
    out = p.assess(pu())
    assert p.state() == state and out.status.detail == detail and out.status.verdict == V.NOT_CONFIGURED and not out.signals


def test_missing_dir_and_file_instead_of_dir_are_invalid(tmp_path):
    f = tmp_path / "afile"
    f.write_text("x")
    for bad in (tmp_path / "nope", f):
        p = provider(bad, verifier=FakeVerifier(), factory=Factory())
        out = p.assess(pu())
        assert p.state() == UrlMlState.MODEL_DIR_INVALID and out.status.detail == "url_ml_model_dir_invalid" and not out.signals


def test_enabled_and_valid_dir_but_no_verifier_stays_unverified_and_unavailable(model_dir):
    p = provider(model_dir)
    out = p.assess(pu())
    assert p.state() == UrlMlState.NOT_VERIFIED
    assert out.status.verdict == V.UNAVAILABLE and out.status.detail == "url_ml_not_verified" and not out.signals


def test_verifier_without_factory_or_factory_without_verifier_never_runs(model_dir):
    f = Factory()
    v = FakeVerifier()
    assert provider(model_dir, verifier=v).assess(pu()).status.verdict == V.UNAVAILABLE
    assert provider(model_dir, factory=f).assess(pu()).status.verdict == V.UNAVAILABLE
    assert v.calls == 0 and f.calls == 0


def test_construction_and_state_are_lazy(model_dir):
    v, f = FakeVerifier(), Factory()
    p = provider(model_dir, verifier=v, factory=f)
    p.state()
    p.state()
    assert v.calls == 0 and f.calls == 0


def test_config_alone_cannot_enable_inference_and_no_files_are_opened(model_dir, monkeypatch):
    opened = []
    real_open = builtins.open

    def spy(file, *a, **k):
        opened.append(str(file))
        return real_open(file, *a, **k)

    p = provider(model_dir)  # enabled, valid dir containing a canary .joblib, no verifier
    with monkeypatch.context() as m:
        m.setattr(builtins, "open", spy)
        m.setattr(Path, "read_bytes", lambda *a, **k: (_ for _ in ()).throw(AssertionError("read_bytes")))
        m.setattr(Path, "read_text", lambda *a, **k: (_ for _ in ()).throw(AssertionError("read_text")))
        m.setattr(Path, "open", lambda *a, **k: (_ for _ in ()).throw(AssertionError("Path.open")))
        for _ in range(3):
            assert p.assess(pu()).status.verdict == V.UNAVAILABLE
    assert not [o for o in opened if "canary" in o or o.endswith(".joblib")]


# ---------------------------------------------------------------- model dir confinement
def test_relative_dir_needs_root_and_traversal_or_symlink_escape_is_rejected(tmp_path):
    root = tmp_path / "proj"
    (root / "models").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    assert resolve_model_dir(Path("models"), root) == (root / "models").resolve()
    assert resolve_model_dir(Path("models"), None) is None                       # relative without root
    assert resolve_model_dir(Path("../outside"), root) is None                   # traversal
    assert resolve_model_dir(outside, root) is None                              # absolute path outside root
    (root / "link").symlink_to(outside)
    assert resolve_model_dir(Path("link"), root) is None                         # symlink escape
    assert resolve_model_dir(outside, None) == outside.resolve()                 # no root configured: absolute accepted
    assert resolve_model_dir(None, root) is None


# ---------------------------------------------------------------- injected fake verifier/runner paths
def test_verified_fake_runner_elevated_score_makes_capped_signal(model_dir):
    p, runner, fac = ready(model_dir, 0.9)
    out = p.assess(pu())
    assert out.status.verdict == V.SUSPICIOUS and len(out.signals) == 1
    s = out.signals[0]
    assert (s.source, s.category, s.code) == (S.URL_ML, C.PHISHING, "URL_ML_SUSPICIOUS")
    assert s.strength == pytest.approx(0.8)  # (0.9-0.5)/0.5
    assert p.state() == UrlMlState.READY and fac.calls == 1


@pytest.mark.parametrize("value", [0.0, 0.3, 0.5])
def test_low_score_is_not_listed_never_clean_and_adds_no_signal(model_dir, value):
    p, *_ = ready(model_dir, value)
    out = p.assess(pu())
    assert out.status.verdict == V.NOT_LISTED and out.status.verdict != V.CLEAN and out.signals == []


def test_strength_mapping_and_threshold_configurable(model_dir):
    assert ready(model_dir, 1.0)[0].assess(pu()).signals[0].strength == 1.0
    p = provider(model_dir, verifier=FakeVerifier(), factory=Factory(FakeRunner(0.9)), threshold=0.8)
    assert p.assess(pu()).signals[0].strength == pytest.approx(0.5)
    with pytest.raises(ValueError):
        UrlMlConfig(score_threshold=1.0)


@pytest.mark.parametrize("bad", [None, "0.9", float("nan"), math.inf, -math.inf, -0.1, 1.5, True, [0.9], {"p": 0.9}, b"0.9"])
def test_invalid_model_output_is_error_never_legitimate(model_dir, bad):
    p, *_ = ready(model_dir, bad)
    out = p.assess(pu())
    assert out.status.verdict == V.ERROR and out.status.detail == "invalid_model_output" and not out.signals


def test_prediction_exception_is_error_and_does_not_crash(model_dir):
    p, *_ = ready(model_dir, raises=True)
    out = p.assess(pu())
    assert out.status.verdict == V.ERROR and out.status.detail == "prediction_error" and not out.signals


def test_verifier_failure_or_exception_is_unavailable_and_loader_never_called(model_dir):
    for verifier in (FakeVerifier(Bad), FakeVerifier(raises=True)):
        fac = Factory()
        p = provider(model_dir, verifier=verifier, factory=fac)
        assert p.assess(pu()).status.verdict == V.UNAVAILABLE
        assert p.assess(pu()).status.verdict == V.UNAVAILABLE
        assert fac.calls == 0 and verifier.calls == 1  # failure is sticky: not retried on every request


def test_loader_exception_is_unavailable_and_sticky(model_dir):
    fac, ver = Factory(raises=True), FakeVerifier()
    p = provider(model_dir, verifier=ver, factory=fac)
    a, b = p.assess(pu()), p.assess(pu())
    assert a.status.detail == b.status.detail == "url_ml_load_failed" and a.status.verdict == V.UNAVAILABLE
    assert fac.calls == 1 and p.state() == UrlMlState.LOAD_FAILED


def test_verifier_that_returns_garbage_fails_closed(model_dir):
    class Weird:
        def verify(self, d):
            return object()
    p = provider(model_dir, verifier=Weird(), factory=Factory())
    assert p.assess(pu()).status.verdict == V.UNAVAILABLE


# ---------------------------------------------------------------- Step 3 privacy decisions
def test_skipped_urls_never_reach_the_runner(model_dir):
    p, runner, fac = ready(model_dir, 0.99)
    for u in ["http://192.168.0.1/x", "http://localhost/", "https://a.com:99999/", "javascript:alert(1)", "https://example.com/" + "a/" * 1500]:
        out = p.assess(pu(u))
        assert out.status.verdict == V.SKIPPED_PRIVACY and not out.signals
    assert runner.seen == [] and fac.calls == 0   # not even loaded


def test_redacted_only_url_gives_runner_the_masked_url_only(model_dir):
    secret_url = "https://a.com/login?otp=482913&email=ravi@example.com&x=1#tok"
    p, runner, _ = ready(model_dir, 0.9)
    out = p.assess(pu(secret_url))
    assert out.status.verdict == V.SUSPICIOUS
    assert runner.seen == ["https://a.com/login?otp=REDACTED&email=REDACTED&x=1"]
    joined = " ".join(runner.seen) + out.signals[0].model_dump_json() + out.status.model_dump_json()
    assert "482913" not in joined and "ravi" not in joined and "#tok" not in joined


def test_allowed_url_gets_sanitised_form_not_original(model_dir):
    p, runner, _ = ready(model_dir, 0.9)
    p.assess(pu("HTTPS://A.com:443/p/../q#frag"))
    assert runner.seen == ["https://a.com/q"]


def test_accepts_url_result_or_processed_url_and_rejects_other_types(model_dir):
    p, runner, _ = ready(model_dir, 0.9)
    x = pu("https://a.com/")
    assert p.assess(x).status.verdict == p.assess(x.result).status.verdict == V.SUSPICIOUS
    for junk in (None, "https://a.com", 5, {"a": 1}):
        out = p.assess(junk)
        assert out.status.verdict == V.UNKNOWN and not out.signals


def test_invalid_url_is_unknown_not_clean(model_dir):
    p, runner, _ = ready(model_dir, 0.9)
    out = p.assess(pu("https://exa mple.com:abc/"))
    assert out.status.verdict in (V.UNKNOWN, V.SKIPPED_PRIVACY) and not out.signals and runner.seen == []


# ---------------------------------------------------------------- logging
def test_no_urls_or_secrets_in_logs_in_any_path(model_dir, caplog):
    caplog.set_level(logging.DEBUG)
    secret = "https://user:pw123@bank.example.org/path?otp=482913&email=ravi@example.com"
    for prov in (UrlMlProvider(), provider(model_dir), ready(model_dir, 0.9)[0], ready(model_dir, raises=True)[0],
                 provider(model_dir, verifier=FakeVerifier(raises=True), factory=Factory()), ready(model_dir, float("nan"))[0]):
        prov.assess(pu(secret))
        prov.assess(pu("http://10.0.0.5/admin?token=abc123secret"))
    text = caplog.text
    for needle in ("pw123", "482913", "ravi", "bank.example.org", "10.0.0.5", "abc123secret", "otp=", "/path", "admin"):
        assert needle not in text, needle


# ---------------------------------------------------------------- scoring integration (Step 2 unchanged)
def analyze(outcome, extra_signals=(), extra_statuses=(), has_url=True, engine=None):
    return (engine or RiskEngine()).analyze(list(extra_signals) + outcome.signals, list(extra_statuses) + [outcome.status], Ctx(has_url=has_url))


def test_step2_defaults_are_unchanged():
    c = ScoringConfig.default()
    assert c.ml_group_cap_points == 25 and c.url_unverified_floor == 30 and c.high_requires_non_ml_points == 40
    assert (c.medium_min, c.high_min) == (30, 65)
    assert c.sources[S.URL_ML].weight_points == 40 and c.sources[S.URL_ML].coverage_weight == 0.3 and c.sources[S.URL_ML].needs_url


@pytest.mark.parametrize("value", [0.51, 0.75, 1.0])
def test_provider_signal_respects_25_point_cap_and_never_high_alone(model_dir, value):
    p, *_ = ready(model_dir, value)
    r = analyze(p.assess(pu()), extra_statuses=all_ti(V.CLEAN))
    assert r.risk_score <= 25 and r.risk_level == L.LOW
    r2 = analyze(p.assess(pu()), extra_statuses=all_ti(V.ERROR))   # providers down: floor 30, still not High
    assert r2.risk_level != L.HIGH


def test_ml_cannot_tip_weak_evidence_into_high(model_dir):
    p, *_ = ready(model_dir, 1.0)
    weak = rule("SHORTENED_LINK", C.PHISHING, 0.5)
    r = analyze(p.assess(pu()), [weak], [st(S.MESSAGE_RULES, V.SUSPICIOUS)])
    assert r.risk_level != L.HIGH and "ML_EVIDENCE_CAPPED" in r.caps_applied


def test_low_model_score_is_not_proof_of_safety_and_never_lowers_risk(model_dir):
    p, *_ = ready(model_dir, 0.01)
    sig, t = vt_flagged(0.9)
    without = RiskEngine().analyze([sig], [t, rules_ran_no_match()], URL)
    with_ml = analyze(p.assess(pu()), [sig], [t, rules_ran_no_match()])
    assert with_ml.risk_score == without.risk_score
    only_ml = analyze(p.assess(pu()))
    assert only_ml.risk_score >= 30 and only_ml.low_risk_assurance is None   # URL still unverified: fail closed


@pytest.mark.parametrize("make", [
    lambda d: UrlMlProvider(),
    lambda d: provider(d),
    lambda d: ready(d, float("nan"))[0],
    lambda d: ready(d, raises=True)[0],
    lambda d: provider(d, verifier=FakeVerifier(Bad), factory=Factory()),
])
def test_any_ml_failure_leaves_url_unverified_never_clean(model_dir, make):
    r = analyze(make(model_dir).assess(pu()))
    assert r.risk_score >= 30 and "URL_UNVERIFIED" in [x.code for x in r.reasons] and r.low_risk_assurance is None


def test_failure_statuses_reported_in_coverage_not_as_answers(model_dir):
    r = analyze(UrlMlProvider().assess(pu()), extra_statuses=all_ti(V.CLEAN) + [rules_ran_no_match()])
    assert r.coverage.failed.get("url_ml") == "not_configured" and S.URL_ML not in r.coverage.answered
    assert r.risk_score == 0 and r.risk_level == L.LOW


def test_disabled_ml_keeps_existing_url_analysis_and_scoring_working():
    out = UrlMlProvider().assess(pu("https://a.com/?otp=1"))
    r = analyze(out, [vt_flagged(0.9)[0]], [vt_flagged(0.9)[1]])
    assert r.risk_level in (L.MEDIUM, L.HIGH) and "VT_MULTI_ENGINE_FLAGGED" in [x.code for x in r.reasons]
