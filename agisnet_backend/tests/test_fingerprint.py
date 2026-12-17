import pytest

from agisnet.core.fingerprint import configure_fingerprint_key, fingerprint


def test_deterministic_and_value_sensitive():
    assert fingerprint("hello") == fingerprint("hello")
    assert fingerprint("hello") != fingerprint("hellp")
    assert len(fingerprint("x")) == 16 and len(fingerprint("x", length=32)) == 32


def test_does_not_contain_input_and_depends_on_key():
    value = "Your OTP is 482913"
    fp = fingerprint(value)
    assert "482913" not in fp and value not in fp
    assert fingerprint(value, key=b"a" * 32) != fingerprint(value, key=b"b" * 32)


def test_configured_secret_changes_fingerprint():
    before = fingerprint("same input")
    configure_fingerprint_key("a-very-long-app-token-secret-0123456789")
    after = fingerprint("same input")
    assert before != after
    configure_fingerprint_key("a-very-long-app-token-secret-0123456789")
    assert fingerprint("same input") == after


@pytest.mark.parametrize("n", [0, 7, 65])
def test_length_bounds(n):
    with pytest.raises(ValueError):
        fingerprint("x", length=n)
