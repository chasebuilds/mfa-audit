"""Normalize authentication method names into strength classes.

Classes:
  phishing_resistant  cryptographic, origin- or channel-bound (FIDO2/passkey,
                      certificate/smart card, platform authenticator)
  strong              MFA-capable but phishable (authenticator push, TOTP, OATH)
  weak                PSTN or email based (SMS, voice, email OTP)
  temporary           temporary access pass (does not count as a standing method)
  none                password or knowledge factors only
  unknown             name not recognized (reported as a load warning)
"""

from __future__ import annotations

import re

_CANON = {
    "phishing_resistant": (
        "fido2", "passkey", "security_key", "webauthn", "windows_hello",
        "windowshelloforbusiness", "whfb", "platform_authenticator", "platform_credential",
        "macos_platform_credential", "certificate", "x509certificate", "cba", "smartcard",
        "smart_card", "piv", "passkey_authenticator", "signed_nonce", "fastpass",
    ),
    "strong": (
        "authenticator_app", "microsoftauthenticator", "microsoft_authenticator", "push",
        "okta_verify", "okta_verify_push", "totp", "softwareoath", "software_oath",
        "hardware_oath", "hardwareoath", "token:software:totp", "token:hardware",
        "google_authenticator", "otp_app",
    ),
    "weak": ("sms", "voice", "call", "phone", "phone_call", "email", "email_otp", "text"),
    "temporary": ("temporary_access_pass", "temporaryaccesspass", "tap"),
    "none": ("password", "security_question", "question", "kba"),
}

_LOOKUP = {name: cls for cls, names in _CANON.items() for name in names}

STRENGTH_ORDER = ("none", "unknown", "temporary", "weak", "strong", "phishing_resistant")


def key(name: str) -> str:
    return re.sub(r"[\s\-]+", "_", name.strip().lower())


def normalize(name: str, aliases: dict[str, str] | None = None) -> str:
    """Vendor name to canonical key, applying lowercase profile aliases first."""
    raw = name.strip().lower()
    return key((aliases or {}).get(raw, raw))


def classify(name: str) -> str:
    k = key(name)
    if k in _LOOKUP:
        return _LOOKUP[k]
    squashed = k.replace("_", "")
    for n, cls in _LOOKUP.items():
        if n.replace("_", "") == squashed:
            return cls
    return "unknown"


def classes(methods: set[str]) -> set[str]:
    """Strength classes present in an already-normalized method set."""
    return {classify(m) for m in methods}


def has_phishing_resistant(methods: set[str]) -> bool:
    return "phishing_resistant" in classes(methods)


def has_mfa(methods: set[str]) -> bool:
    return bool(classes(methods) & {"phishing_resistant", "strong", "weak"})


def weak_only(methods: set[str]) -> bool:
    c = classes(methods)
    return "weak" in c and not c & {"phishing_resistant", "strong"}


def best(methods: set[str]) -> str:
    c = classes(methods) or {"none"}
    return max(c, key=STRENGTH_ORDER.index)
