Seeded eval over 60 synthetic tenants.

| Check | Title | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| MFA001 | User has no MFA method | 36 | 0 | 0 | 100.0% | 100.0% |
| MFA002 | Only weak MFA methods (SMS, voice or email) | 31 | 0 | 0 | 100.0% | 100.0% |
| MFA003 | Admin without a phishing-resistant method | 30 | 0 | 0 | 100.0% | 100.0% |
| ACC001 | Stale account | 29 | 0 | 0 | 100.0% | 100.0% |
| ACC002 | Stale admin | 32 | 0 | 0 | 100.0% | 100.0% |
| ACC003 | Disabled account still holds roles | 33 | 0 | 0 | 100.0% | 100.0% |
| BG001 | Too few break-glass accounts | 30 | 0 | 0 | 100.0% | 100.0% |
| BG002 | Break-glass account in scope of an enforced policy | 16 | 0 | 0 | 100.0% | 100.0% |
| BG003 | Break-glass account without a phishing-resistant method | 25 | 0 | 0 | 100.0% | 100.0% |
| BG004 | Break-glass account signed in recently | 21 | 0 | 0 | 100.0% | 100.0% |
| SVC001 | Service or shared account with interactive sign-in | 28 | 0 | 0 | 100.0% | 100.0% |
| GST001 | Guest user with an admin role | 30 | 0 | 0 | 100.0% | 100.0% |
| CA001 | No enforced MFA policy for all users and all apps | 16 | 0 | 0 | 100.0% | 100.0% |
| CA002 | Admin not covered by an enforced MFA policy | 32 | 0 | 0 | 100.0% | 100.0% |
| CA003 | MFA policy exclusion is too broad | 12 | 0 | 0 | 100.0% | 100.0% |
| CA004 | Report-only policy counted as not enforcing | 41 | 0 | 0 | 100.0% | 100.0% |
| CA005 | Legacy authentication not blocked | 29 | 0 | 0 | 100.0% | 100.0% |
| CA006 | User not covered by an enforced MFA policy | 824 | 0 | 0 | 100.0% | 100.0% |

Hard negatives: 3027 checked, 0 fired.

| Known limit | Case | Behaves as documented |
|---|---|---|
| KL1 | Service account with no label and no naming match | yes |
| KL2 | MFA policy that exempts a trusted location | yes |
| KL3 | Custom authentication strength name | yes |
| KL4 | Break-glass account with no tag and no naming match | yes |
| KL5 | Eligible (just-in-time) admin outside role-targeted policy | yes |
