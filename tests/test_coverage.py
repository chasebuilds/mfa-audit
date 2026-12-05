from conftest import mfa_all

from mfa_audit import coverage as cv
from mfa_audit.model import RoleAssignment


def cov(t, uid):
    return cv.user_coverage(t, uid)


def test_all_users_policy_covers_member(b):
    uid = b.user("u")
    c = cov(b.t, uid)
    assert c.covered and c.status == "covered" and c.by == ["ca-all"]


def test_break_glass_expected(b):
    uid = sorted(b.t.groups["EmergencyAccess"])[0]
    c = cov(b.t, uid)
    assert c.status == "expected" and not c.covered
    assert any("excluded via group EmergencyAccess" in r for r in c.reasons)


def test_disabled_status(b):
    uid = b.user("gone", enabled=False)
    assert cov(b.t, uid).status == "disabled"


def test_exclusion_beats_inclusion_direct(b):
    uid = b.user("u")
    b.t.policies[0]["users"]["exclude"] = [uid]
    c = cov(b.t, uid)
    assert not c.covered and "excluded directly" in c.reasons[0]


def test_exclusion_beats_explicit_inclusion(b):
    uid = b.user("u")
    b.t.policies = [mfa_all(users={"include": [uid], "exclude": [uid]})]
    assert not cov(b.t, uid).covered


def test_exclude_group_beats_include_group(b):
    uid = b.user("u")
    b.t.groups.update({"A": {uid}, "B": {uid}})
    b.t.policies = [mfa_all(users={"include_groups": ["A"], "exclude_groups": ["B"]})]
    c = cov(b.t, uid)
    assert not c.covered and "excluded via group B" in c.reasons[0]


def test_include_group_resolution(b):
    uid, other = b.user("u"), b.user("v")
    b.t.groups["Sales"] = {uid}
    b.t.policies = [mfa_all(users={"include_groups": ["Sales"]})]
    assert cov(b.t, uid).covered and not cov(b.t, other).covered


def test_nested_group_inclusion(b):
    uid = b.user("u")
    b.t.groups.update({"Team": {uid}, "Dept": {"Team"}, "Org": {"Dept"}})
    b.t.policies = [mfa_all(users={"include_groups": ["Org"]})]
    assert cov(b.t, uid).covered


def test_nested_group_exclusion(b):
    uid = b.user("u")
    b.t.groups.update({"Inner": {uid}, "Outer": {"Inner"}})
    b.t.policies[0]["users"]["exclude_groups"] = ["Outer"]
    assert not cov(b.t, uid).covered


def test_group_cycle_does_not_loop(b):
    uid = b.user("u")
    b.t.groups.update({"A": {"B", uid}, "B": {"A"}})
    assert b.t.member_groups(uid) == {"A", "B"}
    assert b.t.group_members("A") == {uid}


def test_role_inclusion_active(b):
    uid = b.user("adm", methods={"fido2"}, roles=["Security Administrator"])
    b.t.policies = [mfa_all(users={"include_roles": ["Security Administrator"]})]
    assert cov(b.t, uid).covered


def test_role_inclusion_case_insensitive(b):
    uid = b.user("adm", methods={"fido2"}, roles=["Security Administrator"])
    b.t.policies = [mfa_all(users={"include_roles": ["security administrator"]})]
    assert cov(b.t, uid).covered


def test_role_inclusion_eligible_not_in_scope(b):
    uid = b.user("adm", methods={"fido2"}, roles=[RoleAssignment("Security Administrator", "eligible")])
    b.t.policies = [mfa_all(users={"include_roles": ["Security Administrator"]})]
    c = cov(b.t, uid)
    assert not c.covered and "eligible, not active" in c.reasons[0]


def test_role_exclusion(b):
    uid = b.user("adm", methods={"fido2"}, roles=["Exchange Administrator"])
    b.t.policies[0]["users"]["exclude_roles"] = ["Exchange Administrator"]
    assert "excluded via role" in cov(b.t, uid).reasons[0]


def test_guest_token_include_and_exclude(b):
    g = b.user("p@partner.example", user_type="guest")
    m = b.user("m")
    b.t.policies = [mfa_all(users={"include": ["GuestsOrExternalUsers"]})]
    assert cov(b.t, g).covered and not cov(b.t, m).covered
    b.t.policies = [mfa_all(users={"include": ["All"], "exclude": ["GuestsOrExternalUsers"]})]
    assert not cov(b.t, g).covered and cov(b.t, m).covered


def test_report_only_not_counted_but_flagged(b):
    uid = b.user("u")
    b.t.policies[0]["state"] = "report_only"
    c = cov(b.t, uid)
    assert not c.covered and c.report_only_would_cover
    assert "report-only" in c.reasons[0]


def test_disabled_policy_not_counted(b):
    uid = b.user("u")
    b.t.policies[0]["state"] = "disabled"
    assert not cov(b.t, uid).covered and not cov(b.t, uid).report_only_would_cover


def test_app_subset_not_all_apps(b):
    uid = b.user("u")
    b.t.policies[0]["apps"] = {"include": ["mail"]}
    assert "does not cover all cloud apps" in cov(b.t, uid).reasons[0]


def test_app_exclusion_breaks_all_apps(b):
    uid = b.user("u")
    b.t.policies[0]["apps"] = {"include": ["All"], "exclude": ["hr-portal"]}
    assert not cov(b.t, uid).covered


def test_location_exclusion_narrows(b):
    uid = b.user("u")
    b.t.policies[0]["conditions"] = {"locations": {"include": ["All"], "exclude": ["office"]}}
    assert "locations exclude office" in cov(b.t, uid).reasons[0]


def test_client_app_condition_narrows(b):
    uid = b.user("u")
    b.t.policies[0]["conditions"] = {"client_app_types": ["browser"]}
    assert not cov(b.t, uid).covered


def test_risk_condition_narrows(b):
    uid = b.user("u")
    b.t.policies[0]["conditions"] = {"sign_in_risk": ["high"]}
    assert not cov(b.t, uid).covered


def test_client_app_all_is_fine(b):
    uid = b.user("u")
    b.t.policies[0]["conditions"] = {"client_app_types": ["all"], "locations": {"include": ["All"]}}
    assert cov(b.t, uid).covered


def test_or_with_compliant_device_is_not_mfa(b):
    uid = b.user("u")
    b.t.policies[0]["grant"] = {"operator": "OR", "controls": ["mfa", "compliant_device"]}
    assert not cov(b.t, uid).covered


def test_and_with_compliant_device_is_mfa(b):
    uid = b.user("u")
    b.t.policies[0]["grant"] = {"operator": "AND", "controls": ["mfa", "compliant_device"]}
    assert cov(b.t, uid).covered


def test_authentication_strength_counts(b):
    uid = b.user("u")
    b.t.policies[0]["grant"] = {"controls": ["authentication_strength:phishing_resistant"]}
    assert cov(b.t, uid).covered


def test_block_policy_is_not_mfa(b):
    assert not cv.requires_mfa({"grant": {"controls": ["block"]}})
    assert not cv.requires_mfa({"grant": {"controls": []}})


def test_no_mfa_policy_reason(b):
    uid = b.user("u")
    b.t.policies = []
    assert cov(b.t, uid).reasons == ["no policy requires MFA"]


def test_second_policy_covers_when_first_excludes(b):
    uid = b.user("u")
    b.t.policies[0]["users"]["exclude"] = [uid]
    b.t.policies.append(mfa_all(id="ca-backup", users={"include": [uid]}))
    assert cov(b.t, uid).by == ["ca-backup"]


def test_unrelated_policy_reasons_trimmed(b):
    uid = b.user("u")
    b.t.policies[0]["users"]["exclude"] = [uid]
    b.t.policies.append(mfa_all(id="other", users={"include_groups": ["Nobody"]}))
    assert all("other" not in r for r in cov(b.t, uid).reasons)


def test_summary_percent_excludes_break_glass(b):
    b.user("u1")
    u2 = b.user("u2")
    b.t.policies[0]["users"]["exclude"] = [u2]
    s = cv.summary(cv.compute(b.t))
    assert (s["covered"], s["uncovered"], s["expected"], s["percent"]) == (1, 1, 2, 50.0)
