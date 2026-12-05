"""Column-mapping profiles for user exports.

A profile maps the columns of a vendor's user export onto mfa-audit's fields
and translates vendor method names. The two built-in vendor-style profiles use
generic column names chosen to resemble common Okta-style and Entra-style
exports. They were NOT checked against vendor documentation; write your own
profile JSON (see docs/profiles.md) for a real export format.
"""

from __future__ import annotations

import json
from pathlib import Path

FIELDS = ("id", "display_name", "enabled", "user_type", "account_type", "tags", "created")

GENERIC = {
    "name": "generic",
    "users": {f: f for f in FIELDS},
    "enabled_values": ["true", "1", "yes", "enabled", "active"],
    "guest_values": ["guest", "external"],
    "account_type_map": {"service": "service", "shared": "shared", "user": "user"},
    "tag_separator": ";",
    "method_aliases": {},
}

OKTA_LIKE = {
    "name": "okta-like",
    "users": {
        "id": "login",
        "display_name": "displayName",
        "enabled": "status",
        "user_type": "userType",
        "account_type": "accountKind",
        "tags": "labels",
        "created": "created",
    },
    "enabled_values": ["active", "password_expired", "locked_out", "recovery"],
    "disabled_value": "SUSPENDED",
    "enabled_value": "ACTIVE",
    "guest_values": ["guest", "external"],
    "account_type_map": {"service": "service", "shared": "shared", "human": "user"},
    "tag_separator": "|",
    "method_aliases": {
        "call": "voice",
        "push": "okta_verify_push",
        "token:software:totp": "totp",
        "webauthn": "fido2",
        "signed_nonce": "fastpass",
    },
}

ENTRA_LIKE = {
    "name": "entra-like",
    "users": {
        "id": "userPrincipalName",
        "display_name": "displayName",
        "enabled": "accountEnabled",
        "user_type": "userType",
        "account_type": "employeeType",
        "tags": "extensionAttribute1",
        "created": "createdDateTime",
    },
    "enabled_values": ["true"],
    "disabled_value": "False",
    "enabled_value": "True",
    "guest_values": ["guest"],
    "account_type_map": {"service": "service", "shared": "shared", "employee": "user"},
    "tag_separator": ";",
    "method_aliases": {
        "microsoftAuthenticator": "microsoft_authenticator",
        "windowsHelloForBusiness": "windows_hello",
        "softwareOath": "software_oath",
        "temporaryAccessPass": "temporary_access_pass",
        "x509Certificate": "certificate",
        "passwordlessMicrosoftAuthenticator": "microsoft_authenticator",
        "phone": "sms",
    },
}

BUILTIN = {p["name"]: p for p in (GENERIC, OKTA_LIKE, ENTRA_LIKE)}


def load_profile(spec: str | dict | None) -> dict:
    """Resolve a built-in profile name, a JSON file path, or a dict."""
    if spec is None:
        return GENERIC
    if isinstance(spec, dict):
        base = dict(GENERIC)
        base.update(spec)
        return base
    if spec in BUILTIN:
        return BUILTIN[spec]
    path = Path(spec)
    if path.is_file():
        return load_profile(json.loads(path.read_text(encoding="utf-8")))
    raise ValueError(f"unknown profile {spec!r}; built-ins: {', '.join(BUILTIN)}")


def alias_map(profile: dict) -> dict[str, str]:
    """Vendor method name (lowercased) to canonical name."""
    return {k.lower(): v for k, v in profile.get("method_aliases", {}).items()}


def vendor_name(profile: dict, canonical: str) -> str:
    """Canonical method name to the first vendor name that maps to it."""
    for k, v in profile.get("method_aliases", {}).items():
        if v == canonical:
            return k
    return canonical


def account_type_out(profile: dict, account_type: str) -> str:
    for k, v in profile.get("account_type_map", {}).items():
        if v == account_type:
            return k
    return account_type
