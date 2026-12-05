import pytest

from mfa_audit import methods as m


@pytest.mark.parametrize(
    "name,cls",
    [
        ("FIDO2", "phishing_resistant"), ("passkey", "phishing_resistant"), ("Windows Hello", "phishing_resistant"),
        ("certificate", "phishing_resistant"), ("smart-card", "phishing_resistant"),
        ("platform_authenticator", "phishing_resistant"),
        ("microsoft_authenticator", "strong"), ("TOTP", "strong"), ("okta_verify_push", "strong"),
        ("sms", "weak"), ("voice", "weak"), ("email", "weak"),
        ("password", "none"), ("temporary_access_pass", "temporary"), ("carrier pigeon", "unknown"),
    ],
)
def test_classify(name, cls):
    assert m.classify(name) == cls


def test_normalize_applies_aliases():
    assert m.normalize("WebAuthn", {"webauthn": "fido2"}) == "fido2"
    assert m.normalize(" Smart Card ") == "smart_card"


def test_weak_only_and_has_mfa():
    assert m.weak_only({"sms", "password"})
    assert not m.weak_only({"sms", "totp"})
    assert not m.weak_only({"password"})
    assert m.has_mfa({"sms"}) and not m.has_mfa({"password", "temporary_access_pass"})


def test_best():
    assert m.best({"sms", "fido2"}) == "phishing_resistant"
    assert m.best(set()) == "none"
