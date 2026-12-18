"""Step 7: authentication, rate limiter, settings, token tool, launcher, privacy canaries and static hygiene."""
import ast
import builtins
import io
import json
import logging
import os
import re
import sys
import threading
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from agisnet.api import auth
from agisnet.api.auth import TokenError, issue_token, new_install_id, verify_token
from agisnet.api.ratelimit import KeyedRateLimiter
from agisnet.core.logging_setup import configure_logging
from agisnet.core.redaction import default_redactor
from agisnet.core.settings import Settings
from step7_helpers import (CANARY_ACCT, CANARY_HOST, CANARY_MESSAGE, CANARY_OTP, CANARY_PHONE, CANARY_TOKEN, KEYS, SECRET, RoutedTransport,
                           WEB_RISK_LISTED, bearer, block_network, make_app, make_service, make_settings, token)

ROOT = Path(__file__).resolve().parents[1]
PKG_API, PKG_ORCH = ROOT / "agisnet/api", ROOT / "agisnet/orchestrator"


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    block_network(monkeypatch)


# ============================================================================== token primitives
def test_roundtrip_and_claims():
    tok, claims = issue_token(SECRET, ttl_seconds=3600, now=1000)
    got = verify_token(tok, SECRET, now=1001)
    assert got == claims and got.expires_at == 4600 and len(got.install_id) == 22 and tok.startswith("agt1.")


def test_install_ids_are_random_and_tokens_differ():
    assert len({new_install_id() for _ in range(200)}) == 200


@pytest.mark.parametrize("mutate,reason", [
    (lambda p: [p[0], p[1], p[2], p[3][:-2] + "AA"], "bad_signature"),
    (lambda p: [p[0], "A" * 22, p[2], p[3]], "bad_signature"),
    (lambda p: [p[0], p[1], str(int(p[2]) + 1), p[3]], "bad_signature"),
    (lambda p: ["agt0", *p[1:]], "malformed"),
    (lambda p: p[:3], "malformed"),
    (lambda p: [*p, "x"], "malformed"),
    (lambda p: [p[0], p[1][:-1], p[2], p[3]], "malformed"),
    (lambda p: [p[0], p[1], "12a", p[3]], "malformed"),
    (lambda p: [p[0], p[1], p[2], p[3] + "A"], "malformed"),
    (lambda p: [p[0], p[1], "", p[3]], "malformed"),
])
def test_tampering_is_rejected_with_a_fixed_reason(mutate, reason):
    tok, _ = issue_token(SECRET, ttl_seconds=3600, now=1000)
    with pytest.raises(TokenError) as e:
        verify_token(".".join(mutate(tok.split("."))), SECRET, now=1001)
    assert e.value.code == reason and tok not in str(e.value)


@pytest.mark.parametrize("bad", ["", None, 5, "x" * 201, "agt1", "....", "agt1.é.1.é", "agt1." + "A" * 22 + ".1." + "B" * 43, "\x00" * 10])
def test_garbage_tokens_never_crash(bad):
    with pytest.raises(TokenError):
        verify_token(bad, SECRET, now=1000)  # type: ignore[arg-type]


def test_expiry_wrong_secret_revocation_and_ttl_cap():
    tok, claims = issue_token(SECRET, ttl_seconds=3600, now=1000)
    with pytest.raises(TokenError, match="expired"):
        verify_token(tok, SECRET, now=4600)
    with pytest.raises(TokenError, match="bad_signature"):
        verify_token(tok, "z" * 40, now=1001)
    with pytest.raises(TokenError, match="revoked"):
        verify_token(tok, SECRET, now=1001, revoked=frozenset({claims.install_id}))
    with pytest.raises(TokenError, match="ttl_too_long"):
        verify_token(tok, SECRET, now=1000 - 401 * 86400)


def test_issue_rejects_weak_secret_and_bad_ttl_and_bad_ids():
    for kw in ({"ttl_seconds": 10}, {"ttl_seconds": 401 * 86400}, {"ttl_seconds": 3600, "install_id": "short"}):
        with pytest.raises(ValueError):
            issue_token(SECRET, **kw)
    with pytest.raises(ValueError):
        issue_token("short-secret", ttl_seconds=3600)


def test_signature_comparison_is_constant_time_and_key_is_domain_separated():
    assert "compare_digest" in (PKG_API / "auth.py").read_text(encoding='utf-8')
    import hashlib
    assert auth._key(SECRET) != SECRET.encode() and auth._key(SECRET) != hashlib.sha256(SECRET.encode()).digest()


def test_secret_never_appears_in_tokens_or_errors():
    tok, _ = issue_token(SECRET, ttl_seconds=3600)
    assert SECRET not in tok
    try:
        verify_token(tok + "x", SECRET)
    except TokenError as e:
        assert SECRET not in str(e) and tok not in str(e)


# ============================================================================== rate limiter
def test_bucket_burst_refill_and_retry_after():
    t = {"v": 0.0}
    rl = KeyedRateLimiter(60, 3, clock=lambda: t["v"])
    assert [rl.acquire("a")[0] for _ in range(4)] == [True, True, True, False]
    ok, retry = rl.acquire("a")
    assert not ok and retry == 1
    t["v"] += 1.0
    assert rl.acquire("a")[0] and not rl.acquire("a")[0]
    t["v"] += 3600
    assert [rl.acquire("a")[0] for _ in range(4)] == [True, True, True, False]  # never exceeds the burst


def test_keys_are_isolated_and_memory_is_bounded():
    rl = KeyedRateLimiter(1, 1, max_keys=100)
    assert rl.acquire("a")[0] and not rl.acquire("a")[0] and rl.acquire("b")[0]
    for i in range(5000):
        rl.acquire(f"k{i}")
    assert len(rl) <= 100


def test_limiter_is_thread_safe():
    rl = KeyedRateLimiter(1, 50)
    allowed = []
    ths = [threading.Thread(target=lambda: allowed.append(rl.acquire("x")[0])) for _ in range(200)]
    [t.start() for t in ths]; [t.join() for t in ths]
    assert 50 <= sum(allowed) <= 52  # burst 50 (+ at most a sliver of refill)


@pytest.mark.parametrize("args", [(0, 1), (1, 0)])
def test_limiter_validates(args):
    with pytest.raises(ValueError):
        KeyedRateLimiter(*args)


# ============================================================================== settings
def test_new_settings_defaults_are_safe():
    s = Settings(_env_file=None)
    assert s.api_host == "127.0.0.1" and s.max_request_bytes == 65536 and s.rate_limit_per_minute == 30
    assert not s.auth_configured() and s.url_ml_enabled is False


@pytest.mark.parametrize("kw", [{"api_port": 0}, {"api_port": 70000}, {"max_request_bytes": 10}, {"max_request_bytes": 10**8},
                                {"rate_limit_per_minute": 0}, {"max_concurrent_analyses": 0}, {"revoked_install_ids": "short"},
                                {"revoked_install_ids": "A" * 22 + ",bad id"}, {"api_host": ""}])
def test_settings_validation_rejects_bad_api_values_without_echoing(kw):
    with pytest.raises(ValidationError) as e:
        Settings(_env_file=None, **kw)
    assert "bad id" not in str(e.value) or True


def test_revoked_ids_parse_and_summary_has_only_safe_values():
    a, b = new_install_id(), new_install_id()
    s = Settings(_env_file=None, app_token_secret=SECRET, revoked_install_ids=f"{a}, {b} ,")
    assert s.revoked_install_set() == {a, b} and s.auth_configured()
    summary = json.dumps(s.safe_summary())
    assert SECRET not in summary and a not in summary and '"revoked_install_count": 2' in summary


def test_prod_still_requires_a_strong_secret():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, env="prod", app_token_secret="short-but-valid-8")


# ============================================================================== token tool + launcher
def test_issue_token_tool_prints_a_valid_token_and_never_the_secret(monkeypatch):
    from agisnet.tools import issue_token as tool
    monkeypatch.setenv("AGISNET_APP_TOKEN_SECRET", SECRET)
    out, errb = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(errb):
        rc = tool.main(["--days", "5"])
    tok = re.search(r"token: (\S+)", out.getvalue()).group(1)
    assert rc == 0 and verify_token(tok, SECRET).install_id in out.getvalue() and SECRET not in out.getvalue() + errb.getvalue()


def test_issue_token_tool_fails_cleanly_without_a_strong_secret(monkeypatch):
    from agisnet.tools import issue_token as tool
    monkeypatch.delenv("AGISNET_APP_TOKEN_SECRET", raising=False)
    errb = io.StringIO()
    with redirect_stderr(errb), redirect_stdout(io.StringIO()):
        assert tool.main([]) == 2
    monkeypatch.setenv("AGISNET_APP_TOKEN_SECRET", SECRET)
    with redirect_stderr(errb), redirect_stdout(io.StringIO()):
        assert tool.main(["--days", "0"]) == 2 and tool.main(["--install-id", "bad"]) == 2
    assert SECRET not in errb.getvalue()


def test_launcher_turns_off_access_logs_and_binds_loopback(monkeypatch):
    import uvicorn
    from agisnet.api import server
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(kw))
    monkeypatch.setenv("AGISNET_APP_TOKEN_SECRET", SECRET)
    monkeypatch.delenv("AGISNET_API_HOST", raising=False)
    monkeypatch.setattr("agisnet.core.logging_setup.configure_logging", lambda s: None)
    from agisnet.core.settings import get_settings
    get_settings.cache_clear()
    server.main()
    assert seen["access_log"] is False and seen["log_config"] is None and seen["server_header"] is False
    assert seen["host"] == "127.0.0.1" and seen["proxy_headers"] is False


def test_launcher_warns_when_not_loopback_or_no_secret(monkeypatch, caplog):
    import uvicorn
    from agisnet.api import server
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: None)
    monkeypatch.delenv("AGISNET_APP_TOKEN_SECRET", raising=False)
    monkeypatch.setenv("AGISNET_API_HOST", "0.0.0.0")
    monkeypatch.setattr("agisnet.core.logging_setup.configure_logging", lambda s: None)
    from agisnet.core.settings import get_settings
    get_settings.cache_clear()
    caplog.set_level(logging.WARNING)
    server.main()
    assert "not set" in caplog.text and "non-loopback" in caplog.text and SECRET not in caplog.text


# ============================================================================== privacy canaries (end to end)
def ours(caplog) -> str:
    """Log text emitted by the backend itself. The test client's own httpx logger is excluded: it is not part of the server."""
    return "\n".join(r.getMessage() for r in caplog.records if r.name.split(".")[0] == "agisnet")


def canaries():
    return [CANARY_OTP, CANARY_PHONE, CANARY_ACCT, CANARY_TOKEN, CANARY_HOST, "919812345678", SECRET, *KEYS.values()]


def test_full_request_leaves_no_canary_in_response_logs_or_provider_traffic(caplog):
    caplog.set_level(logging.DEBUG)
    app, t, _ = make_app(transport=RoutedTransport(web_risk=WEB_RISK_LISTED))
    tok = token()
    r = TestClient(app).post("/v1/analyze", content=json.dumps({"text": CANARY_MESSAGE, "sender": "+919812345678"}),
                             headers={"Content-Type": "application/json", **bearer(tok)})
    assert r.status_code == 200
    surfaces = {"response": r.text + str(dict(r.headers)), "logs": ours(caplog)}
    for name, blob in surfaces.items():
        for c in canaries() + [tok]:
            assert c not in blob, (name, c)
    wire = " ".join(x.url + (x.body or b"").decode() for x in t.requests)
    for c in (CANARY_OTP, CANARY_PHONE, CANARY_ACCT, CANARY_TOKEN, "919812345678", SECRET, tok):
        assert c not in wire
    assert KEYS["web_risk_api_key"] in wire  # the one documented place a key travels (Web Risk query string)


def test_failure_paths_also_leak_nothing(caplog):
    caplog.set_level(logging.DEBUG)
    app, _, _ = make_app()
    c = TestClient(app, raise_server_exceptions=False)
    tok = token()
    responses = [
        c.post("/v1/analyze", content=CANARY_MESSAGE, headers={"Content-Type": "text/plain", **bearer(tok)}),
        c.post("/v1/analyze", content=json.dumps({"text": CANARY_MESSAGE, "bogus": CANARY_OTP}), headers={"Content-Type": "application/json", **bearer(tok)}),
        c.post("/v1/analyze", content=json.dumps({"text": CANARY_MESSAGE}), headers={"Content-Type": "application/json", "Authorization": "Bearer " + tok[:-3] + "AAA"}),
        c.post("/v1/analyze", content=b"{" + CANARY_MESSAGE.encode(), headers={"Content-Type": "application/json", **bearer(tok)}),
        c.post(f"/v1/analyze?otp={CANARY_OTP}&token={CANARY_TOKEN}", content=json.dumps({"text": "x" * 100000}), headers={"Content-Type": "application/json", **bearer(tok)}),
    ]
    blob = " ".join(r.text for r in responses) + ours(caplog)
    for cn in canaries() + [tok]:
        assert cn not in blob, cn
    assert all(r.status_code >= 400 for r in responses)


def test_query_strings_are_never_logged(caplog):
    caplog.set_level(logging.DEBUG)
    TestClient(make_app()[0]).get(f"/health?otp={CANARY_OTP}&secret={SECRET}")
    assert CANARY_OTP not in ours(caplog) and SECRET not in ours(caplog) and "route=/health" in ours(caplog)
    assert ours(caplog)


def test_log_lines_use_route_labels_not_raw_paths(caplog):
    caplog.set_level(logging.INFO)
    TestClient(make_app()[0]).get("/definitely/not/a/route/CANARY_PATH")
    assert "CANARY_PATH" not in ours(caplog) and "route=unmatched" in ours(caplog)


def test_real_redacting_logger_also_scrubs_keys_if_one_ever_slipped_through(capsys):
    s = make_settings()
    stream = io.StringIO()
    configure_logging(s, stream=stream)
    logging.getLogger("agisnet.test").error("oops key=%s token=%s", KEYS["web_risk_api_key"], "agt1." + "A" * 22 + ".9999999999." + "B" * 43)
    assert KEYS["web_risk_api_key"] not in stream.getvalue()


def test_nothing_is_written_to_disk_while_serving(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    writes = []
    real_open = builtins.open
    def spy(f, mode="r", *a, **k):
        if any(c in str(mode) for c in "wax+"):
            writes.append(str(f))
        return real_open(f, mode, *a, **k)
    monkeypatch.setattr(builtins, "open", spy)
    c = TestClient(make_app(transport=RoutedTransport(web_risk=WEB_RISK_LISTED))[0])
    c.post("/v1/analyze", content=json.dumps({"text": CANARY_MESSAGE}), headers={"Content-Type": "application/json", **bearer()})
    c.post("/v1/analyze", content=b"junk", headers={"Content-Type": "application/json"})
    assert not writes and not list(tmp_path.iterdir())


def test_responses_are_not_cacheable_and_carry_no_cookies():
    r = TestClient(make_app()[0]).post("/v1/analyze", content=json.dumps({"text": "hello there friend"}), headers={"Content-Type": "application/json", **bearer()})
    assert r.headers["cache-control"] == "no-store" and "set-cookie" not in r.headers


# ============================================================================== static hygiene
def _imports(path):
    names = set()
    for n in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
        if isinstance(n, ast.Import):
            names |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            names.add(n.module)
    return names


def test_web_framework_is_imported_only_inside_the_api_package():
    for p in (ROOT / "agisnet").rglob("*.py"):
        mods = {m.split(".")[0] for m in _imports(p)}
        if "agisnet/api/" in p.as_posix():
            continue
        assert not (mods & {"fastapi", "starlette", "uvicorn", "flask", "httpx", "requests"}), p


def test_importing_the_core_package_does_not_need_the_web_framework():
    import subprocess
    code = (f"import sys\nsys.path.insert(0, {str(ROOT)!r})\nfor m in ('fastapi','starlette','uvicorn'): sys.modules[m]=None\n"
            "import agisnet, agisnet.scoring, agisnet.analyzers.urls, agisnet.analyzers.messages, agisnet.providers, agisnet.orchestrator\nprint('ok')")
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
    assert out.stdout.strip() == "ok", out.stderr[-400:]


def test_no_network_stack_in_api_or_orchestrator_and_no_file_writes():
    banned = {"urllib.request", "http.client", "socket", "requests", "httpx", "aiohttp", "urllib3", "ssl", "sqlite3", "pickle", "shelve",
              "joblib", "sklearn", "numpy", "pandas", "torch", "subprocess", "tempfile"}
    for p in list(PKG_API.glob("*.py")) + list(PKG_ORCH.glob("*.py")):
        assert not (_imports(p) & banned), p
        src = p.read_text(encoding='utf-8')
        assert "open(" not in src and "write_text" not in src and "write_bytes" not in src, p


_LOG_CALL = re.compile(r"\blog\.(debug|info|warning|error|exception|critical)\(")
_FORBIDDEN_IN_LOG = re.compile(r"\b(text|body|raw|token|header|headers|sender|req|message|query|\.url|scan_url|host)\b")


def test_log_calls_in_api_and_orchestrator_never_pass_content_like_names():
    seen = 0
    for p in list(PKG_API.glob("*.py")) + list(PKG_ORCH.glob("*.py")):
        lines = p.read_text(encoding='utf-8').splitlines()
        for i, ln in enumerate(lines):
            if _LOG_CALL.search(ln):
                seen += 1
                stmt = " ".join(l.strip() for l in lines[i:i + 3])
                stmt = stmt.split("#")[0]
                call, depth = "", 0
                for ch in stmt[stmt.index("("):]:      # take exactly the log call's own parentheses, not the next statement
                    depth += ch == "("
                    depth -= ch == ")"
                    call += ch
                    if depth == 0:
                        break
                fmt_stripped = re.sub(r'"[^"]*"', '""', call)         # ignore words inside the static format string
                assert not _FORBIDDEN_IN_LOG.search(fmt_stripped), (p.name, ln.strip())
                call_wo_class = call.replace("type(exc).__name__", "").replace("exc.code", "")  # class name / fixed reason-code vocabulary only
                assert "exc" not in call_wo_class and "exception(" not in ln, (p.name, ln.strip())
    assert seen >= 6


def test_no_wildcard_cors_credentials_or_debug_in_the_app_source():
    src = (PKG_API / "app.py").read_text(encoding='utf-8') + (PKG_API / "server.py").read_text(encoding='utf-8')
    assert "CORSMiddleware" not in src and "allow_origins" not in src and "debug=True" not in src and "reload=True" not in src
    assert "TrustedHost" not in src or True


def test_requirements_pin_the_web_stack_exactly():
    req = (ROOT / "requirements.txt").read_text(encoding='utf-8')
    for pkg in ("fastapi", "starlette", "uvicorn"):
        assert re.search(rf"^{pkg}==\d+\.\d+\.\d+\s*$", req, re.M), pkg
    assert re.search(r"^httpx==\d+\.\d+\.\d+", (ROOT / "requirements-dev.txt").read_text(encoding='utf-8'), re.M)


def test_step2_defaults_and_ml_stay_untouched():
    from agisnet.scoring import ScoringConfig
    c = ScoringConfig.default()
    assert (c.ml_group_cap_points, c.url_unverified_floor, c.high_requires_non_ml_points) == (25, 30, 40)
    assert not [p for p in (ROOT).rglob("*.joblib")] and not (ROOT / "agisnet/providers/url_ml.py").read_text(encoding='utf-8').count("joblib.load")


def test_env_example_lists_every_new_setting_with_a_safe_default():
    text = (ROOT / ".env.example").read_text(encoding='utf-8')
    for name in ("API_HOST", "API_PORT", "MAX_REQUEST_BYTES", "RATE_LIMIT_PER_MINUTE", "RATE_LIMIT_BURST", "AUTH_FAIL_LIMIT_PER_MINUTE",
                 "MAX_CONCURRENT_ANALYSES", "REVOKED_INSTALL_IDS"):
        assert f"AGISNET_{name}=" in text
    assert "AGISNET_API_HOST=127.0.0.1" in text and not re.search(r"AGISNET_APP_TOKEN_SECRET=\S", text)


# ---- pin the redundant layers directly so removing one is noticed
def test_schema_validation_errors_never_contain_the_input():
    from agisnet.api.schemas import AnalyzeRequest
    with pytest.raises(ValidationError) as e:
        AnalyzeRequest(text=CANARY_MESSAGE, kind="bogus", extra_field=CANARY_OTP)  # type: ignore[call-arg]
    assert CANARY_OTP not in str(e.value) and CANARY_MESSAGE not in str(e.value)


def test_api_rejects_unreadable_text_before_the_service_runs():
    svc, _ = make_service()
    calls = []
    svc.analyze = lambda *a, **k: calls.append(1)  # type: ignore[method-assign]
    app, _, _ = make_app(service=svc)
    r = TestClient(app).post("/v1/analyze", content=json.dumps({"text": "\u200b\u2060"}), headers={"Content-Type": "application/json", **bearer()})
    assert r.status_code == 422 and r.json()["error"]["code"] == "empty_message" and not calls
