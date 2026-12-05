# mfa-audit

Offline auditor for identity provider exports. Point it at a folder of exported users,
groups, role assignments, sign-in summaries, registered authentication methods and a
simplified conditional-access policy file. It reports who has no MFA or only SMS, which
admins lack a phishing-resistant method, stale and orphaned privilege, break-glass
account problems, and exactly which users no enforced MFA policy reaches, with the reason.

> **Portfolio project.** Built by chasebuilds as a demonstration. It is not affiliated
> with, endorsed by, or derived from Okta, Microsoft or any other vendor. It reads files
> only and never connects to an identity provider, tenant or API. Every example in this
> repository is synthetic (made-up names, domains ending in `.example`). It has never been
> run against a real tenant, and its results on real exports are unverified.

![Overview, light theme](docs/overview-light.png)

| Dark theme | Findings |
|---|---|
| ![Overview, dark theme](docs/overview-dark.png) | ![Findings view](docs/findings.png) |

Open [docs/example-report.html](docs/example-report.html) for the full self-contained
report (no external fonts, scripts or images; light and dark with a toggle; respects
`prefers-reduced-motion`).

## Install

Python 3.11 or newer, standard library only at run time.

```sh
pip install -e ".[dev]"     # from a clone; pytest and ruff for development
mfa-audit --version
```

The distribution name `mfa-audit` was free on PyPI when checked on 2026-12-05
(`https://pypi.org/pypi/mfa-audit/json` returned 404). It is not published.

## Quick start

```sh
mfa-audit demo ./demo                      # synthetic tenant + report.html/.md/findings.json
mfa-audit audit ./demo/tenant              # text findings
mfa-audit audit ./demo/tenant -f html -o report.html
mfa-audit audit ./demo/tenant -f json --fail-on high   # exit 2 if any high or critical
mfa-audit coverage ./demo/tenant -f csv    # per-user CA coverage with reasons
mfa-audit checks -f md                     # list every check
mfa-audit eval --tenants 60 --strict       # seeded precision/recall
```

`audit` formats: `text`, `json`, `csv`, `md`, `html`. Options: `--profile`,
`--as-of YYYY-MM-DD`, `--stale-days N` (90), `--bg-recent-days N` (7), `--only ID,ID`,
`--fail-on SEVERITY`, `-o FILE`.

## Input folder

Only `users.csv` or `users.json` is required.

| File | Columns |
|---|---|
| `users.csv` / `users.json` | set by the profile: id, display_name, enabled, user_type, account_type, tags, created |
| `groups.csv` | `group,member` (a member can be another group; nesting is expanded, cycles are safe) |
| `roles.csv` | `user,role,status,privileged` (status `active` or `eligible`; `privileged` overrides the built-in admin role list) |
| `signins.csv` | `user,last_sign_in,last_interactive_sign_in,legacy_auth_count` |
| `methods.csv` | `user,method` one row per registered method |
| `policies.json` | `{"policies": [...]}` simplified conditional-access policies, below |
| `tenant.json` | optional: `as_of`, `profile`, `stale_days`, `bg_recent_days`, `break_glass: {tag, name_patterns}` |

### Profiles

Three built-in column profiles: `generic`, `okta-like` and `entra-like`. The vendor-style
two use generic column names (for example `login`/`status` and
`userPrincipalName`/`accountEnabled`) chosen to resemble common exports. **I did not read
vendor export documentation while building them**, so they are not guaranteed to match a
real export. Write your own profile JSON for a real format: see
[docs/profiles.md](docs/profiles.md).

### Policy shape

```json
{"id": "ca-01", "name": "Require MFA for all users", "state": "enabled",
 "users": {"include": ["All"], "exclude_groups": ["EmergencyAccess"],
           "include_groups": [], "include_roles": [], "exclude": [], "exclude_roles": []},
 "apps": {"include": ["All"], "exclude": []},
 "conditions": {"client_app_types": ["all"], "locations": {"include": ["All"], "exclude": []}},
 "grant": {"operator": "OR", "controls": ["mfa"]}}
```

`state` is `enabled`, `disabled` or `report_only` (`enabledForReportingButNotEnforced`
is accepted). `include` takes `All`, user ids, or `GuestsOrExternalUsers`. Grant controls
counted as MFA: `mfa`, `phishing_resistant_mfa`, `authentication_strength:mfa`,
`authentication_strength:passwordless`, `authentication_strength:phishing_resistant`.

## How coverage is computed

For each enabled user, a policy gives MFA coverage when all of these hold:

1. state is `enabled` (report-only and disabled do not count);
2. every way to satisfy the grant includes MFA (`AND` with an MFA control, or `OR` where
   every control is an MFA control; `mfa OR compliant_device` does not count);
3. apps include `All` with no app exclusions;
4. no narrowing condition (client-app subset, location or platform include/exclude, risk levels);
5. the user is in scope. Exclusion always beats inclusion. Groups are expanded through
   nesting; role targeting uses **active** role assignments only.

A user is covered when at least one policy passes. Uncovered users get one reason per MFA
policy (excluded via group X, report-only, does not cover all cloud apps, locations
exclude Y, role is eligible not active, and so on). Break-glass accounts are reported as
"expected" and left out of the coverage percentage.

## Checks

| ID | Severity | Check |
|---|---|---|
| MFA001 | high | User has no MFA method (password only or nothing) |
| MFA002 | medium | Only weak MFA methods (SMS, voice or email) |
| MFA003 | high | Admin without a phishing-resistant method (FIDO2/passkey, certificate, platform authenticator) |
| ACC001 | low | Stale account (no sign-in in N days, or never signed in and older than N days) |
| ACC002 | high | Stale admin |
| ACC003 | medium (high for admin roles) | Disabled account still holds roles |
| BG001 | high (critical at zero) | Fewer than 2 break-glass accounts |
| BG002 | high | Break-glass account in scope of an enforced policy (report-only needs no exclusion) |
| BG003 | high | Break-glass account without a phishing-resistant method |
| BG004 | medium | Break-glass account signed in within N days (verify drill or incident) |
| SVC001 | medium | Service or shared account with interactive sign-in |
| GST001 | high | Guest user with an admin role |
| CA001 | high | No enforced MFA policy for all users and all apps |
| CA002 | high | Admin not covered by an enforced MFA policy |
| CA003 | medium | MFA policy excludes more than max(3, 5% of users), break-glass not counted |
| CA004 | low | Report-only MFA or block policy counted as not enforcing |
| CA005 | high | Legacy authentication not blocked for all users |
| CA006 | medium | User not covered by an enforced MFA policy, with reasons |

Every finding carries the check's plain-language explanation and fix; see
[docs/checks.md](docs/checks.md) (`mfa-audit checks -f md`). Break-glass accounts are found
by tag (`break-glass` by default) or name pattern (`break[-_.]?glass`,
`^emergency[-_.]?access`), both configurable in `tenant.json`. Service accounts are found by
`account_type` service/shared or names starting `svc-`, `shared-`, `service-`.

Method classes: phishing-resistant (fido2, passkey, windows_hello, platform credential,
certificate, smart card), strong but phishable (authenticator push, TOTP, OATH), weak
(sms, voice, email), temporary (temporary access pass, not counted), none (password).

## Evaluation

`mfa-audit eval` generates seeded synthetic tenants. Each starts from a clean baseline
(two break-glass accounts excluded from CA, admins with FIDO2, an all-users MFA policy, an
admin policy, a legacy-auth block) and gets a random subset of 17 planted issues. Every
tenant is written to disk in one of the three profiles and read back before auditing,
so the loaders are exercised too. The generator keeps its own answer key, including the
expected CA002/CA006 users, computed from what it changed rather than by calling the
coverage code.

Result for `mfa-audit eval --tenants 60` (seed 1):

| Check | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| MFA001 | 36 | 0 | 0 | 100.0% | 100.0% |
| MFA002 | 31 | 0 | 0 | 100.0% | 100.0% |
| MFA003 | 30 | 0 | 0 | 100.0% | 100.0% |
| ACC001 | 29 | 0 | 0 | 100.0% | 100.0% |
| ACC002 | 32 | 0 | 0 | 100.0% | 100.0% |
| ACC003 | 33 | 0 | 0 | 100.0% | 100.0% |
| BG001 | 30 | 0 | 0 | 100.0% | 100.0% |
| BG002 | 16 | 0 | 0 | 100.0% | 100.0% |
| BG003 | 25 | 0 | 0 | 100.0% | 100.0% |
| BG004 | 21 | 0 | 0 | 100.0% | 100.0% |
| SVC001 | 28 | 0 | 0 | 100.0% | 100.0% |
| GST001 | 30 | 0 | 0 | 100.0% | 100.0% |
| CA001 | 16 | 0 | 0 | 100.0% | 100.0% |
| CA002 | 32 | 0 | 0 | 100.0% | 100.0% |
| CA003 | 12 | 0 | 0 | 100.0% | 100.0% |
| CA004 | 41 | 0 | 0 | 100.0% | 100.0% |
| CA005 | 29 | 0 | 0 | 100.0% | 100.0% |
| CA006 | 824 | 0 | 0 | 100.0% | 100.0% |

Hard negatives: 3027 checked, 0 fired. They include an admin with SMS plus a FIDO2 key, a
user with SMS plus an authenticator app, break-glass accounts excluded from every policy
and signed in 30 to 80 days ago (a drill), a user 89 days since sign-in, a five-day-old
account that has not signed in, a non-privileged role, guests without roles,
non-interactive service accounts, disabled leavers with no roles, and a disabled old MFA
policy.

**Read this number carefully.** The generator, the answer key and the checks were written
by the same person against the same rules, so 100% shows the code does what the rules say
on data shaped like the generator's. It says nothing about accuracy on real exports, whose
columns, method names, policy features and edge cases the generator does not model.

### Known limits (scored separately, `eval` checks they still behave as documented)

| ID | Case | What the tool does |
|---|---|---|
| KL1 | Service account with no label and no `svc-`-style name | Treated as a person: SVC001 missed, MFA001 fires instead |
| KL2 | MFA policy that exempts a trusted location | Counts as not covering every sign-in: CA001 fires (conservative) |
| KL3 | Custom authentication strength name | Not recognized as MFA: CA001 fires (false positive) |
| KL4 | Untagged break-glass account with an unmatched name | Counted as an admin: BG001 says too few, CA002 reports its expected exclusion |
| KL5 | Eligible-only (just-in-time) admin targeted by role | Role scope uses active assignments, so CA002 fires even if your provider applies the policy on activation |

### Other limits

- The policy format is a simplification. Not modeled: device filters, named-location
  contents, session controls, authentication contexts, workload identities, terms of
  use, per-app MFA settings outside conditional access, Okta sign-on and authentication
  policy rules, and security defaults.
- No policy merging semantics beyond "any enabled policy that requires MFA". A block
  policy is never counted as coverage.
- Sign-in data is a summary (last sign-in, last interactive, legacy count), not logs, so
  break-glass monitoring is judged only by "signed in recently", not by whether an alert
  exists.
- Privileged roles come from a fixed list of role names plus the `privileged` column. A
  custom admin role needs that column.
- The vendor-style profiles were not validated against vendor documentation or real files.

## Development

```sh
py -3.14 -m venv .venv && .venv/Scripts/python -m pip install -e ".[dev]"
ruff check .
pytest -q
```

Tests cover each check planted and its hard negatives, coverage precedence (exclusion
over inclusion, nested groups, roles, guests, report-only, app and condition narrowing,
grant operators), the profiles and loader round trip, the CLI, the HTML report, a check
that `src/` imports no network modules, and a scan for a banned dash character.

## References

Pages read while building this (fetched 2026-12-05):

- Microsoft Learn, "Manage emergency access admin accounts":
  https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access
  (two or more accounts; passkey/FIDO2 or certificate auth; exclude from policies that block or
  restrict sign-in; report-only policies need no exclusion; alert on every sign-in; validate
  at least every 90 days).
- Microsoft Learn, authentication methods overview:
  https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods
  (served the "Microsoft Entra authentication overview" page; lists Windows Hello for
  Business, platform credential for macOS, passkeys/FIDO2 and certificate-based
  authentication as phishing-resistant).
- NIST SP 800-63B-4: https://pages.nist.gov/800-63-4/sp800-63b.html (only cryptographic
  authenticators can be phishing-resistant, via channel binding or verifier name binding;
  PSTN out-of-band is a restricted authenticator). Only the first part of this long page
  was read.

## Related projects

- [access-review](https://github.com/chasebuilds/access-review): offline identity and access review for small organizations
- [iam-policy-lab](https://github.com/chasebuilds/iam-policy-lab): offline AWS IAM policy evaluator and auditor
- [ldap-lint](https://github.com/chasebuilds/ldap-lint): offline Active Directory export auditor

## License

MIT, see [LICENSE](LICENSE).
