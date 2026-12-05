from conftest import ago, found, mfa_all

from mfa_audit import checks
from mfa_audit.model import RoleAssignment, SignIn


def test_clean_builder_tenant_has_no_findings(b):
    b.user("ava.reed")
    assert found(b.t) == set()


def test_every_check_has_metadata():
    assert len(checks.CHECKS) == 18
    for c in checks.CHECKS.values():
        assert c.severity in checks.SEVERITIES
        assert c.explanation and c.fix and c.title


# ---- MFA001 / MFA002 / MFA003 --------------------------------------------
def test_mfa001_password_only(b):
    uid = b.user("pat", methods={"password"})
    assert ("MFA001", uid) in found(b.t)


def test_mfa001_nothing_registered(b):
    uid = b.user("pat", methods=())
    assert ("MFA001", uid) in found(b.t)


def test_mfa001_ignores_service_accounts(b):
    b.user("svc-backup", methods=(), interactive=False)
    assert not found(b.t, "MFA001")


def test_mfa001_ignores_disabled(b):
    b.user("gone", methods=(), enabled=False)
    assert not found(b.t, "MFA001")


def test_mfa002_sms_only(b):
    uid = b.user("pat", methods={"password", "sms"})
    assert found(b.t, "MFA002") == {("MFA002", uid)}
    assert not found(b.t, "MFA001")


def test_mfa002_voice_and_email(b):
    uid = b.user("pat", methods={"voice", "email"})
    assert ("MFA002", uid) in found(b.t)


def test_mfa002_hard_negative_sms_plus_app(b):
    b.user("pat", methods={"sms", "microsoft_authenticator"})
    assert not found(b.t, "MFA002")


def test_mfa003_admin_with_push_only(b):
    uid = b.user("adm", methods={"microsoft_authenticator"}, roles=["Security Administrator"])
    assert ("MFA003", uid) in found(b.t)


def test_mfa003_hard_negative_admin_sms_plus_fido2(b):
    b.user("adm", methods={"sms", "fido2"}, roles=["Global Administrator"])
    assert not found(b.t, "MFA003")
    assert not found(b.t, "MFA002")


def test_mfa003_certificate_and_whfb_count(b):
    b.user("a1", methods={"certificate"}, roles=["Global Administrator"])
    b.user("a2", methods={"windows_hello"}, roles=["User Administrator"])
    assert not found(b.t, "MFA003")


def test_mfa003_non_privileged_role_ignored(b):
    b.user("rr", methods={"microsoft_authenticator"}, roles=["Reports Reader"])
    assert not found(b.t, "MFA003")


def test_mfa003_privileged_flag_overrides_role_name(b):
    uid = b.user("x", methods={"totp"}, roles=[RoleAssignment("Custom Ops Role", privileged=True)])
    assert ("MFA003", uid) in found(b.t)


def test_mfa003_eligible_admin_counts(b):
    uid = b.user("x", methods={"totp"}, roles=[RoleAssignment("Global Administrator", "eligible")])
    assert ("MFA003", uid) in found(b.t)


# ---- ACC ------------------------------------------------------------------
def test_acc001_stale(b):
    uid = b.user("old", last=200)
    assert ("ACC001", uid) in found(b.t)


def test_acc001_boundary(b):
    b.user("edge", last=90)
    assert not found(b.t, "ACC001")
    uid = b.user("over", last=91)
    assert found(b.t, "ACC001") == {("ACC001", uid)}


def test_acc001_never_signed_in_old_account(b):
    uid = b.user("ghost", last=None, created=ago(300))
    assert ("ACC001", uid) in found(b.t)


def test_acc001_new_hire_not_stale(b):
    b.user("newbie", last=None, created=ago(5))
    assert not found(b.t, "ACC001")


def test_acc001_stale_days_setting(b):
    uid = b.user("mid", last=40)
    b.t.settings.stale_days = 30
    assert ("ACC001", uid) in found(b.t)


def test_acc002_stale_admin_not_acc001(b):
    uid = b.user("adm", methods={"fido2"}, last=150, roles=["Exchange Administrator"])
    f = found(b.t)
    assert ("ACC002", uid) in f and ("ACC001", uid) not in f


def test_acc003_disabled_with_admin_role_is_high(b):
    uid = b.user("leaver", enabled=False, roles=["Helpdesk Administrator"])
    fs = [f for f in checks.run(b.t) if f.check == "ACC003"]
    assert [(f.subject, f.severity) for f in fs] == [(uid, "high")]


def test_acc003_disabled_with_plain_role_is_medium(b):
    b.user("leaver", enabled=False, roles=["Reports Reader"])
    assert [f.severity for f in checks.run(b.t) if f.check == "ACC003"] == ["medium"]


def test_acc003_hard_negative_disabled_no_roles(b):
    b.user("leaver", enabled=False)
    assert not found(b.t, "ACC003")


# ---- break-glass ------------------------------------------------------------
def test_bg_clean_baseline(b):
    f = found(b.t)
    assert not {x for x in f if x[0].startswith("BG")}


def test_bg001_one_account(b):
    b.t.users.pop(f"breakglass-01@{'test-org.example'}")
    f = [x for x in checks.run(b.t) if x.check == "BG001"]
    assert len(f) == 1 and f[0].severity == "high"


def test_bg001_none_is_critical(b):
    for uid in list(b.t.users):
        b.t.users.pop(uid)
    assert [x.severity for x in checks.run(b.t) if x.check == "BG001"] == ["critical"]


def test_bg_identified_by_tag(b):
    uid = b.user("tier0-standby", methods={"fido2"}, last=40, tags=frozenset({"Break-Glass"}))
    assert b.t.is_break_glass(uid)


def test_bg_custom_name_pattern(b):
    uid = b.user("zz-rescue-1", methods={"fido2"})
    assert not b.t.is_break_glass(uid)
    b.t.settings.break_glass.name_patterns = (r"^zz-rescue",)
    assert b.t.is_break_glass(uid)


def test_bg002_not_excluded(b):
    uid = sorted(b.t.groups["EmergencyAccess"])[0]
    b.t.groups["EmergencyAccess"].discard(uid)
    assert ("BG002", uid) in found(b.t)


def test_bg002_hard_negative_report_only_needs_no_exclusion(b):
    uid = sorted(b.t.groups["EmergencyAccess"])[0]
    b.t.policies.append({"id": "ro", "state": "report_only", "users": {"include": ["All"]},
                         "apps": {"include": ["All"]}, "grant": {"controls": ["mfa"]}})
    assert ("BG002", uid) not in found(b.t)


def test_bg003_weak_method(b):
    uid = sorted(b.t.groups["EmergencyAccess"])[0]
    b.t.methods[uid] = {"password", "sms"}
    assert ("BG003", uid) in found(b.t)


def test_bg004_recent_signin(b):
    uid = sorted(b.t.groups["EmergencyAccess"])[0]
    b.t.signins[uid] = SignIn(ago(2), ago(2))
    assert ("BG004", uid) in found(b.t)


def test_bg004_hard_negative_old_drill(b):
    uid = sorted(b.t.groups["EmergencyAccess"])[0]
    b.t.signins[uid] = SignIn(ago(45), ago(45))
    assert ("BG004", uid) not in found(b.t)


def test_bg_accounts_never_stale_or_uncovered(b):
    for uid in b.t.groups["EmergencyAccess"]:
        b.t.signins[uid] = SignIn(ago(400), None)
    assert found(b.t) == set()


# ---- service / guest --------------------------------------------------------
def test_svc001_interactive_service(b):
    uid = b.user("svc-scan", methods=(), last=2, account_type="service")
    assert ("SVC001", uid) in found(b.t)


def test_svc001_shared_by_name_pattern(b):
    uid = b.user("shared-frontdesk", methods=(), last=2)
    assert ("SVC001", uid) in found(b.t)


def test_svc001_hard_negative_non_interactive(b):
    b.user("svc-backup", methods=(), last=1, interactive=False, account_type="service")
    assert not found(b.t, "SVC001")


def test_gst001_guest_admin(b):
    uid = b.user("partner.x@partner.example", methods={"fido2"}, user_type="guest", roles=["User Administrator"])
    assert ("GST001", uid) in found(b.t)


def test_gst001_hard_negative_guest_no_role(b):
    b.user("partner.y@partner.example", user_type="guest")
    assert not found(b.t, "GST001")


# ---- conditional access ------------------------------------------------------
def test_ca001_missing(b):
    b.t.policies = [p for p in b.t.policies if p["id"] != "ca-all"]
    b.user("u")
    assert ("CA001", "tenant") in found(b.t)


def test_ca001_report_only_named_in_message(b):
    b.t.policies[0]["state"] = "report_only"
    msg = next(f.message for f in checks.run(b.t) if f.check == "CA001")
    assert "ca-all" in msg


def test_ca001_group_scoped_policy_is_not_baseline(b):
    b.t.policies[0]["users"] = {"include_groups": ["Staff"]}
    assert ("CA001", "tenant") in found(b.t)


def test_ca002_admin_excluded(b):
    uid = b.user("adm", methods={"fido2"}, roles=["Global Administrator"])
    b.t.policies[0]["users"]["exclude"] = [uid]
    assert ("CA002", uid) in found(b.t)
    assert ("CA006", uid) not in found(b.t)


def test_ca003_broad_group_exclusion(b):
    users = [b.user(f"c{i}") for i in range(5)]
    b.t.groups["Contractors"] = set(users)
    b.t.policies[0]["users"]["exclude_groups"].append("Contractors")
    f = found(b.t)
    assert ("CA003", "ca-all") in f
    assert all(("CA006", u) in f for u in users)


def test_ca003_hard_negative_small_exclusion(b):
    users = [b.user(f"c{i}") for i in range(3)]
    b.t.groups["Pilot"] = set(users[:2])
    b.t.policies[0]["users"]["exclude_groups"].append("Pilot")
    assert not found(b.t, "CA003")


def test_ca003_break_glass_exclusion_not_counted(b):
    for i in range(3):
        uid = b.user(f"breakglass-1{i}", methods={"fido2"}, last=40)
        b.t.groups["EmergencyAccess"].add(uid)
    assert not found(b.t, "CA003")


def test_ca004_report_only(b):
    b.t.policies.append(mfa_all(id="ro", state="report_only"))
    assert ("CA004", "ro") in found(b.t)


def test_ca004_accepts_vendor_state_spelling(b):
    b.t.policies.append(mfa_all(id="ro", state="enabledForReportingButNotEnforced"))
    assert ("CA004", "ro") in found(b.t)


def test_ca004_disabled_policy_not_flagged(b):
    b.t.policies.append(mfa_all(id="old", state="disabled"))
    assert not found(b.t, "CA004")


def test_ca005_legacy_not_blocked(b):
    b.t.policies = [p for p in b.t.policies if p["id"] != "ca-legacy"]
    uid = b.user("imap-user")
    b.t.signins[uid].legacy_auth_count = 3
    f = next(x for x in checks.run(b.t) if x.check == "CA005")
    assert f.evidence["legacy_users"] == [uid]


def test_ca005_legacy_policy_report_only_does_not_count(b):
    b.t.policies[1]["state"] = "report_only"
    assert ("CA005", "tenant") in found(b.t)


def test_ca005_legacy_policy_missing_other_clients(b):
    b.t.policies[1]["conditions"]["client_app_types"] = ["exchange_active_sync"]
    assert ("CA005", "tenant") in found(b.t)


def test_ca006_user_excluded_directly(b):
    uid = b.user("u")
    b.t.policies[0]["users"]["exclude"] = [uid]
    assert found(b.t, "CA006") == {("CA006", uid)}


def test_findings_sorted_by_severity(b):
    b.user("pat", methods={"sms"})
    b.user("adm", methods={"totp"}, roles=["Global Administrator"])
    sev = [f.severity for f in checks.run(b.t)]
    assert sev == sorted(sev, key=checks.SEVERITIES.index)


def test_only_filter(b):
    b.user("pat", methods={"sms"})
    b.user("old", last=300)
    assert {f.check for f in checks.run(b.t, {"ACC001"})} == {"ACC001"}
