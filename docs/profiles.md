# Column-mapping profiles

A profile tells mfa-audit which column of your user export holds each field, which
values mean "enabled" or "guest", and how vendor method names map to canonical ones.

Built-ins: `generic`, `okta-like`, `entra-like`. The two vendor-style profiles use
generic column names chosen to look like common exports. They were not checked
against Okta or Microsoft documentation, so treat them as starting points.

```json
{
  "name": "my-export",
  "users": {
    "id": "mail",
    "display_name": "name",
    "enabled": "state",
    "user_type": "kind",
    "account_type": "category",
    "tags": "labels",
    "created": "created_at"
  },
  "enabled_values": ["active", "enabled"],
  "guest_values": ["guest", "external"],
  "account_type_map": {"svc": "service", "shared-mailbox": "shared", "person": "user"},
  "tag_separator": ";",
  "method_aliases": {"u2f": "fido2", "text message": "sms"}
}
```

Rules:

- Missing keys fall back to the `generic` profile.
- A missing `users` field mapping falls back to a column with the field's own name.
- `enabled_values` and `guest_values` are compared lowercase. An empty `enabled` cell means enabled.
- `method_aliases` keys are compared lowercase; values must be canonical names
  (see `src/mfa_audit/methods.py`). Unknown method names load with a warning and
  count as no method.
- Only the users file is profiled. `groups.csv`, `roles.csv`, `signins.csv`,
  `methods.csv` and `policies.json` use the fixed columns in the README.

Run with `mfa-audit audit ./export --profile my-profile.json`.
