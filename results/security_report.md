Generated 2026-12-10 17:40:02 on 2a34309c7580. Window: last 24 hours. Audit events in window: 37.

## Alerts (10)

| Severity | Alert | Detail |
|---|---|---|
| HIGH | Possible password spray | 11 failed logins against 6 accounts from 172.17.0.2: admin, auditor_ray, billing_kim, clinic_app_old, dr_chen, registrar_diaz |
| HIGH | Added to privileged role | backdoor_svc added to sysadmin by lab_dba at 2026-12-10 17:39:58 |
| HIGH | Denied privilege change | billing_kim: ALTER ROLE db_owner ADD MEMBER billing_kim |
| HIGH | Denied privilege change | billing_kim: RECONFIGURE |
| MEDIUM | Disabled account sign-in attempt | clinic_app_old tried 1 time(s) from 172.17.0.2 |
| MEDIUM | New login created | backdoor_svc created by lab_dba at 2026-12-10 17:39:58 |
| MEDIUM | Denied PHI access | auditor_ray denied 1 time(s) on phi.Patient |
| MEDIUM | Denied PHI access | billing_kim denied 2 time(s) on phi.Encounter, phi.Patient |
| MEDIUM | Denied PHI access | dr_lopez denied 1 time(s) on phi.usp_RevealSSN |
| MEDIUM | SSN reveal refused | registrar_diaz asked for 1 SSN(s) outside their clinic (patient 1) |

## SSN reveal requests

| When | Who | Patient | Outcome | Reason |
|---|---|---|---|---|
| 2026-12-10 17:39:58 | registrar_diaz | 3 | REVEALED | Insurance eligibility check |
| 2026-12-10 17:39:58 | registrar_diaz | 1 | REFUSED_CLINIC | Insurance eligibility check |

Refused reveal attempts (audit): 1 caller(s) without EXECUTE permission. Out-of-clinic requests are refused and logged inside the procedure before any key is opened.

## PHI access by person

| Person | Statements | Allowed | Denied | Objects |
|---|---:|---:|---:|---|
| auditor_ray | 1 | 0 | 1 | phi.Patient |
| billing_kim | 5 | 3 | 2 | billing.vClaimDetail, phi.Encounter, phi.Patient |
| dr_lopez | 5 | 4 | 1 | phi.Encounter, phi.Patient, phi.usp_RevealSSN |
| registrar_diaz | 5 | 5 | 0 | phi.Patient, phi.usp_RevealSSN |

Counted by the login that opened the session, so reads made inside usp_RevealSSN (which runs as its owner) are charged to the person who called it. DBA activity (lab_dba) is reviewed separately.

## Privileged accounts

| Scope | Role | Member | Login state |
|---|---|---|---|
| Server | sysadmin | backdoor_svc | enabled |
| Server | sysadmin | lab_dba | enabled |
| Server | sysadmin | lab_sa_disabled | disabled |
| Server | sysadmin | NT AUTHORITY\NETWORK SERVICE | enabled |

## Control scorecard (scan "weekly", 2026-12-10 17:40:02): 26 of 28 pass

| Check | Severity | Result | Control | Detail |
|---|---|---|---|---|
| C12 | Medium | **FAIL** | sysadmin SQL logins enforce password expiration | CHECK_EXPIRATION off: backdoor_svc |
| C13 | High | **FAIL** | sysadmin limited to approved accounts | Unapproved sysadmin members: backdoor_svc |
| C01 | High | PASS | xp_cmdshell disabled | xp_cmdshell = 0 |
| C02 | Medium | PASS | CLR integration disabled | clr enabled = 0 |
| C03 | Medium | PASS | OLE Automation procedures disabled | Ole Automation Procedures = 0 |
| C04 | Medium | PASS | Ad hoc distributed queries disabled | Ad Hoc Distributed Queries = 0 |
| C05 | Medium | PASS | Cross-database ownership chaining off | cross db ownership chaining = 0 |
| C06 | Low | PASS | Remote dedicated admin connection off | remote admin connections = 0 |
| C07 | Medium | PASS | Scan for startup procedures off | scan for startup procs = 0 |
| C08 | Medium | PASS | Contained database authentication off | contained database authentication = 0 |
| C09 | High | PASS | sa login disabled | principal_id 1 is_disabled = 1 |
| C10 | Low | PASS | sa login renamed | principal_id 1 name = lab_sa_disabled |
| C11 | High | PASS | All SQL logins enforce password policy | CHECK_POLICY off: none |
| C14 | Medium | PASS | Login auditing captures failed logins | audit level = failure |
| C15 | High | PASS | guest cannot connect to user databases | guest CONNECT in: none |
| C16 | High | PASS | TRUSTWORTHY off on user databases | TRUSTWORTHY on: none |
| C17 | High | PASS | public role has no rights on clinic data | 0 grant(s) to public on schemas or user tables |
| C18 | High | PASS | db_owner holds only dbo | Extra db_owner members: none |
| C19 | Medium | PASS | No orphaned database users | Orphaned: none |
| C20 | High | PASS | Row-level security on patient tables | 2 of 2 PHI tables filtered by an enabled policy |
| C21 | Medium | PASS | Dynamic data masking on contact fields | 4 masked column(s) |
| C22 | High | PASS | TDE encrypts ClinicLab at rest | encryption_state = 3 |
| C23 | High | PASS | TDE certificate and key backed up | TDE_ClinicLab_Cert last backed up 2026-12-10 17:39:53 |
| C24 | High | PASS | No SSN stored in plaintext | Plaintext SSN columns: none |
| C25 | High | PASS | Latest full backup is encrypted and under 7 days old | last full 2026-12-10 17:39:55, algorithm aes_256 |
| C26 | Medium | PASS | Client connections are encrypted (TLS) | 1 of 1 connections encrypted |
| C27 | High | PASS | Server audit on: failed logins and role changes | 2 of 2 required action groups in an enabled audit |
| C28 | High | PASS | Reads of PHI are audited | 1 SELECT audit action(s) on schema phi |
