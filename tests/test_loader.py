import json

import pytest

from mfa_audit import checks
from mfa_audit.loader import load_tenant, map_user, parse_date, write_tenant
from mfa_audit.profiles import BUILTIN, ENTRA_LIKE, GENERIC, OKTA_LIKE, load_profile
from mfa_audit.synth import DEMO_PLANTS, generate


def test_parse_date_variants():
    assert str(parse_date("2026-03-04T10:11:12Z")) == "2026-03-04"
    assert parse_date("never") is None and parse_date("") is None


def test_okta_like_mapping():
    u = map_user({"login": "a@x.example", "displayName": "A", "status": "SUSPENDED", "userType": "",
                  "accountKind": "service", "labels": "x|break-glass", "created": "2025-01-01"}, OKTA_LIKE)
    assert u.id == "a@x.example" and not u.enabled and u.account_type == "service"
    assert u.tags == {"x", "break-glass"}


def test_okta_like_active_statuses_enabled():
    for st in ("ACTIVE", "PASSWORD_EXPIRED", "LOCKED_OUT"):
        assert map_user({"login": "a", "status": st}, OKTA_LIKE).enabled


def test_entra_like_mapping():
    u = map_user({"userPrincipalName": "g@x.example", "accountEnabled": "True", "userType": "Guest",
                  "employeeType": "employee", "extensionAttribute1": ""}, ENTRA_LIKE)
    assert u.enabled and u.is_guest and u.account_type == "user"


def test_json_bool_and_list_values():
    u = map_user({"id": "j", "enabled": False, "tags": ["break-glass"]}, GENERIC)
    assert not u.enabled and "break-glass" in u.tags


def test_missing_id_raises():
    with pytest.raises(ValueError):
        map_user({"display_name": "x"}, GENERIC)


def test_profile_from_file(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(json.dumps({"name": "mine", "users": {"id": "mail", "enabled": "on"},
                             "enabled_values": ["yes"]}), encoding="utf-8")
    prof = load_profile(str(p))
    assert prof["name"] == "mine" and prof["tag_separator"] == ";"
    assert map_user({"mail": "m", "on": "yes"}, prof).enabled


def test_unknown_profile():
    with pytest.raises(ValueError):
        load_profile("nope-profile")


@pytest.mark.parametrize("profile", sorted(BUILTIN))
def test_roundtrip_each_profile_gives_same_findings(tmp_path, profile):
    s = generate(3, list(DEMO_PLANTS))
    write_tenant(s.tenant, tmp_path, profile)
    t = load_tenant(tmp_path)
    assert t.warnings == []
    a = {(f.check, f.subject) for f in checks.run(s.tenant)}
    assert {(f.check, f.subject) for f in checks.run(t)} == a


def test_vendor_method_names_written(tmp_path):
    s = generate(3, [])
    write_tenant(s.tenant, tmp_path, "okta-like")
    text = (tmp_path / "methods.csv").read_text(encoding="utf-8")
    assert "webauthn" in text and "fido2" not in text


def test_users_json_accepted(tmp_path):
    (tmp_path / "users.json").write_text(json.dumps({"users": [{"id": "a@x.example"}]}), encoding="utf-8")
    t = load_tenant(tmp_path, as_of="2026-12-01")
    assert list(t.users) == ["a@x.example"] and str(t.settings.as_of) == "2026-12-01"


def test_missing_users_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_tenant(tmp_path)


def test_unknown_user_and_method_warn(tmp_path):
    (tmp_path / "users.csv").write_text("id\na@x.example\n", encoding="utf-8")
    (tmp_path / "methods.csv").write_text("user,method\na@x.example,carrier pigeon\nzz@x.example,sms\n",
                                          encoding="utf-8")
    t = load_tenant(tmp_path)
    assert any("unrecognized method" in w for w in t.warnings)
    assert any("unknown user" in w for w in t.warnings)


def test_manifest_and_overrides(tmp_path):
    (tmp_path / "users.csv").write_text("id\na@x.example\n", encoding="utf-8")
    (tmp_path / "tenant.json").write_text(json.dumps({"as_of": "2026-01-02", "stale_days": 30,
                                                       "break_glass": {"tag": "eaa"}}), encoding="utf-8")
    t = load_tenant(tmp_path, stale_days=60)
    assert str(t.settings.as_of) == "2026-01-02" and t.settings.stale_days == 60
    assert t.settings.break_glass.tag == "eaa"


def test_bom_csv(tmp_path):
    (tmp_path / "users.csv").write_bytes("﻿id,enabled\na@x.example,false\n".encode())
    assert not load_tenant(tmp_path).users["a@x.example"].enabled
