# SQL Server Security and Auditing Lab

A fictional three-clinic medical practice's SQL Server, taken from an insecure starting state to a hardened, encrypted and audited one, then attacked to show that the controls hold and that every attempt is caught and reported.

**One command rebuilds everything from nothing and proves it:** `bash scripts/run_lab.sh` (about 20 seconds plus the image download). The same run happens in GitHub Actions on every push.

| Measure | Before | After |
|---|---|---|
| Security checks passed (28 checks, CIS SQL Server 2022 based) | **6 of 28 (21%)** | **28 of 28** |
| Patient e-mail addresses readable straight from the data file on disk | **600** | **0** (TDE) |
| SSNs stored in plaintext | **600** | **0** (AES-256, bound to the row) |
| Accounts that could read every patient record | everyone (public, guest, a shared db_owner account, a sysadmin app login) | DBAs only; staff see their own clinic's rows |
| Simulated attacks detected in the weekly report | n/a | **11 scenarios → 10 alerts**, incl. a planted backdoor sysadmin |
| Behavior tests | n/a | **35 of 35 pass** ([results/TEST_RESULTS.md](results/TEST_RESULTS.md)) |

All data is synthetic. SSNs use the 900–999 area numbers, which the SSA never issues; phone numbers are 555 numbers; e-mails are @example.com.

## Architecture

```mermaid
flowchart LR
    subgraph Users["Staff logins (one per person, password policy on)"]
        DR["dr_lopez / dr_chen<br/>clinician"]
        BK["billing_kim<br/>billing"]
        RD["registrar_diaz<br/>registration"]
        AR["auditor_ray<br/>compliance_auditor"]
        APP["clinic_app<br/>app_role"]
    end

    subgraph SQL["SQL Server 2022 (TLS on every connection)"]
        subgraph DB["ClinicLab database (TDE, AES-256)"]
            RLS{{"Row-level security<br/>sec.ClinicIsolation"}}
            DDM{{"Dynamic data masking<br/>phone, e-mail, DOB, address"}}
            PHI[("phi.Patient<br/>phi.Encounter")]
            BILL[("billing.Claim<br/>billing.vClaimDetail")]
            SSN["SSN_Enc (AES-256 column key)<br/>phi.usp_RevealSSN + reveal log"]
        end
        AUD["SQL Server Audit<br/>Clinic_Audit (.sqlaudit files)"]
        subgraph SEC["SecOps database"]
            CHK["usp_RunSecurityChecks<br/>28 checks"]
            REP["usp_SecurityReport<br/>weekly Markdown report"]
        end
    end

    BK_OUT["Encrypted backups<br/>verified + test-restored"]

    DR --> RLS --> PHI
    APP --> RLS
    BK --> BILL
    BILL -. masked columns .-> DDM
    PHI -. masked columns .-> DDM
    RD --> SSN
    AR -. permissions only, no PHI .-> DB
    DB -- "every PHI read/write,<br/>allowed or denied" --> AUD
    SQL -- "failed logins, role and<br/>permission changes" --> AUD
    AUD --> REP
    CHK --> REP
    DB --> BK_OUT
```

## What the run does

| Step | Script | What happens |
|---|---|---|
| 0 | [sql/00_setup_lab.sql](sql/00_setup_lab.sql) | Builds ClinicLab (3 clinics, 600 patients, 1,800 encounters, 1,800 claims) **in the insecure state a real audit often finds**: sa enabled, a legacy app login with no password policy and sysadmin rights, guest access, TRUSTWORTHY on, `public` able to read PHI, a shared front-desk account in db_owner, SSNs in plaintext, risky features on. |
| 1 | [sql/10_security_checks.sql](sql/10_security_checks.sql) | Installs 28 checks (CIS Microsoft SQL Server 2022 Benchmark plus the clinic's own controls) and records a **baseline: 6 of 28**. |
| 2 | [sql/20_harden.sql](sql/20_harden.sql) | Turns off unused features, removes the legacy login's sysadmin and disables it, removes BUILTIN\Administrators from sysadmin, revokes guest and public, removes the shared db_owner account, renames and disables sa (only after confirming the named DBA account works). |
| 3 | [sql/30_access_model.sql](sql/30_access_model.sql) | Least-privilege roles (clinician, billing, registration, compliance_auditor, app_role), rights granted to roles only, **row-level security** by clinic assignment (filter + block predicates), **dynamic data masking** with column-level UNMASK for the roles that need it. |
| 4 | [sql/40_encryption.sql](sql/40_encryption.sql) | **TDE** (AES-256) with the certificate backed up first; **SSN column encryption** (AES-256, PatientId as authenticator) with a round-trip check before the plaintext column is dropped; a reveal procedure that needs a reason, checks the caller's clinic and logs every request; **encrypted, checksummed backup**, RESTORE VERIFYONLY, then a real test restore with DBCC CHECKDB. |
| 5 | [sql/50_audit.sql](sql/50_audit.sql) | **SQL Server Audit**: failed logins, login and role changes, permission changes, server setting changes, audit changes; every SELECT/INSERT/UPDATE/DELETE on PHI (allowed or denied) and every SSN reveal. |
| 6 | [scripts/simulate_attacks.sh](scripts/simulate_attacks.sh) | **11 attack and misuse scenarios** (below). |
| 7 | [sql/70_security_report.sql](sql/70_security_report.sql) | **Automated report**: alerts, SSN reveal requests, PHI access by person, privileged accounts and the control scorecard, as Markdown. Includes a SQL Server Agent job for a weekly schedule. |
| 8 | [sql/80_respond.sql](sql/80_respond.sql) | **Response** to the report's top alert: kill the backdoor login's sessions, remove it from sysadmin, disable it, pull its activity from the audit trail, drop it. Final scan: 28 of 28. |
| 9 | [tests/run_tests.sh](tests/run_tests.sh) | **35 behavior tests**: each logs in as a real lab user and checks what that user can and cannot do, or reads the evidence (audit trail, report, data file on disk). |

## Attack simulation and what caught it

| # | Scenario | Control that stopped it | How it shows up |
|---|---|---|---|
| S1 | Password spray: two common passwords against five accounts | Password policy, no shared passwords | HIGH alert "Possible password spray" (11 failures, 6 accounts, one source IP) |
| S2 | Retired legacy app login used with its old password | Login disabled during hardening | MEDIUM alert "Disabled account sign-in attempt" |
| S3 | Billing user queries patient and visit tables directly | DENY on schema phi | MEDIUM alert "Denied PHI access" |
| S4 | Billing user's normal work through the claim view | View + masking | Phone `(XXX) XXX-0001`, DOB `1900-01-01`, no notes, no SSN |
| S5 | Clinician at clinic 1 looks for clinic 2 patients | Row-level security (filter) | 0 rows; sees 200 of 600 patients |
| S6 | Clinician writes a visit into another clinic | Row-level security (block predicate) | Error 33504 |
| S7 | SSN reveal: in-clinic with reason / out-of-clinic / by a clinician | Reveal procedure + EXECUTE only for registration | Revealed and logged / refused and logged (MEDIUM alert) / permission denied (alert) |
| S8 | Normal user adds self to db_owner, enables CLR, grants self PHI access | No permission | HIGH alerts "Denied privilege change" |
| S9 | Compliance auditor reads PHI | VIEW DEFINITION only, DENY on PHI | Can review permissions, PHI denied (alert) |
| S10 | Compromised DBA account plants `backdoor_svc` as sysadmin | Audit on role and login changes, scan check C13 | HIGH alert "Added to privileged role", MEDIUM "New login created", scorecard C13 FAIL; removed in step 8 |
| S11 | Clinician pulls every patient at their clinic | Audit on every PHI read | Counted in "PHI access by person" |

Sample output: [results/security_report.md](results/security_report.md). Raw audit events: [results/audit_events.csv](results/audit_events.csv).

## HIPAA Security Rule mapping

| Safeguard | Requirement | Implemented by |
|---|---|---|
| 164.312(a)(1) Access control | Access only for people and software that need it | Roles only, RLS by clinic, DENY on PHI for billing and auditors, guest/public revoked, sysadmin cut to the named DBA (C13, C15, C17, C18, C20) |
| 164.312(a)(2)(i) Unique user identification | Every user has their own ID | One login per person, shared front-desk account removed, sa disabled and renamed (C09, C10, C18) |
| 164.312(a)(2)(ii) Emergency access | Procedure for getting PHI in an emergency | DBA bypass in the RLS predicate (audited); a separate break-glass role is a listed next step |
| 164.312(a)(2)(iv) Encryption and decryption | Encrypt PHI where reasonable | TDE, SSN column encryption, encrypted backups (C22–C25) |
| 164.312(b) Audit controls | Record and examine activity on systems with PHI | SQL Server Audit on PHI reads/writes and security changes, weekly report (C27, C28) |
| 164.312(c)(1) Integrity | Protect PHI from improper change | Block predicate stops cross-clinic writes, backups with CHECKSUM, CHECKDB on the test restore |
| 164.312(d) Person or entity authentication | Verify who is signing in | Password policy and expiration enforced (C11, C12), failed logins audited (C14) |
| 164.312(e)(1) Transmission security | Protect PHI in transit | Encrypted client connections (C26) |
| 164.308(a)(1)(ii)(D) Information system activity review | Regularly review audit logs and access reports | `usp_SecurityReport`, weekly Agent job |
| 164.308(a)(6) Security incident procedures | Identify, respond to and document incidents | Alerts → [incident runbook](docs/incident-runbook.md) → `80_respond.sql` |
| 164.308(a)(7) Contingency plan | Retrievable exact copies of PHI | Encrypted backup, RESTORE VERIFYONLY, real test restore, certificates backed up first |

## Design decisions

- **sa is disabled last, and only if the named DBA account is confirmed as sysadmin.** Locking out the only admin is the classic hardening mistake.
- **SSN ciphertext is bound to its row.** `ENCRYPTBYKEY` uses the PatientId as an authenticator, so ciphertext copied onto another patient's row decrypts to NULL (test T24).
- **The plaintext SSN column is dropped only after every row round-trips.** If one value doesn't decrypt back to the original, the script stops and keeps the plaintext.
- **The reveal procedure runs as its owner, so it checks the clinic itself.** `EXECUTE AS OWNER` keeps the key away from callers but would also bypass row-level security. The procedure checks `ORIGINAL_LOGIN()` against the clinic assignment, and the report charges the reads to that person, not to `dbo`.
- **Billing works through a view, not the tables.** It gets the claim, diagnosis code and patient name it needs, with phone and DOB masked, no visit notes and no SSN. The view's ownership chain lets billing read through it while the DENY on `phi` blocks direct queries.
- **Masking is not treated as security on its own.** It is defense in depth on top of RLS and roles. Users who can run ad hoc queries can infer masked values, so the auditor role gets no PHI at all.
- **Audit ON_FAILURE = CONTINUE in the lab.** A production PHI system may choose FAIL_OPERATION (no audit, no access). That trade-off is documented in the script.
- **Passwords are generated per run and never written to disk.** The only fixed password is the deliberately weak legacy one that the hardening disables.
- **The alert thresholds are starting points.** For example, 5 failures or 3 accounts from one source counts as a spray. They would be tuned against a real baseline.

## Run it

Needs Docker and about 2 GB of free RAM.

```bash
git clone https://github.com/johnpatsias/sql-server-security-audit.git
cd sql-server-security-audit
bash scripts/run_lab.sh          # KEEP_CONTAINER=1 leaves the server running to explore
```

On Windows, run it from Git Bash or WSL with Docker Desktop. To use an existing SQL Server 2022/2025 **Developer** instance instead (Express has no TDE), run the `sql/` files in order in SSMS with SQLCMD Mode on, after setting the `:setvar` values the header of each file lists.

**Platform note:** SQL Server on Linux has no `xp_cmdshell` or OLE Automation, so on Linux the scripts skip those two settings and checks C01/C03 pass by default. On Windows the same scripts set and clear them.

## Limits and next steps

- Synthetic data, sized to show behavior rather than performance.
- Always Encrypted (client-side keys, so even the DBA can't read the SSNs) needs a Windows certificate store or Azure Key Vault. It's the next step for the SSN column.
- Send the audit to a SIEM (Wazuh) instead of reading files. The capstone healthcare lab does this.
- Add a break-glass role with its own alert, after-hours and bulk-read thresholds, and Windows (Kerberos) logins instead of SQL logins.

## How this was built

I built this with Claude. I planned the controls, attacks and tests and decided the design trade-offs above. Every control is proven by a test that logs in as the affected user, and nothing counts as done until it passes the tests and I've reviewed it.
