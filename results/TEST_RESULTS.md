# Test results

Run 2026-12-10 17:40 UTC against 16.0.4335.5 (Developer Edition (64-bit)).

**35 of 35 passed.**

| Test | What it proves | Result | Evidence |
|---|---|---|---|
| T01 | Baseline scan finds the planted weaknesses (under 30% pass) | PASS | `21` |
| T02 | Final scan: all 28 checks pass | PASS | `28/28` |
| T03 | Original sa account can no longer sign in | PASS | `Sqlcmd: Error: Microsoft ODBC Driver 18 for SQL Server : Login failed for user 'sa'..` |
| T04 | Retired legacy app login is disabled and not sysadmin | PASS | `10` |
| T05 | Weak password is rejected by the password policy | PASS | `Msg 33064, Level 16, State 2, Server 2a34309c7580, Line 1 Password validation failed. The ` |
| T06 | Billing cannot read patient tables directly | PASS | `Msg 229, Level 14, State 5, Server 2a34309c7580, Line 1 The SELECT permission was denied o` |
| T07 | Billing sees masked phone and birth date through its view | PASS | `(XXX) XXX-0001 1900-01-01` |
| T08 | Clinician at clinic 1 sees only clinic 1 patients | PASS | `clinics: 1` |
| T09 | Clinician sees 200 of 600 patients | PASS | `200` |
| T10 | Clinician sees real phone numbers (column-level UNMASK) | PASS | `(561) 555-0003` |
| T11 | Clinician still sees e-mail masked | PASS | `jXXX@XXXX.com` |
| T12 | Clinician cannot write a record into another clinic (block predicate) | PASS | `Msg 33504, Level 16, State 1, Server 2a34309c7580, Line 1 The attempted operation failed b` |
| T13 | App sees only the clinic set in SESSION_CONTEXT (3), and nothing without it | PASS | `0/200/33` |
| T14 | Compliance auditor can review role memberships | PASS | `visible` |
| T15 | Compliance auditor cannot read PHI | PASS | `Msg 229, Level 14, State 5, Server 2a34309c7580, Line 1 The SELECT permission was denied o` |
| T16 | Normal user cannot add themselves to db_owner | PASS | `Msg 15151, Level 16, State 1, Server 2a34309c7580, Line 1 Cannot alter the role 'db_owner'` |
| T17 | TDE: ClinicLab encryption_state = 3, AES 256 | PASS | `3 AES 256` |
| T18 | TDE: patient e-mails readable in the .mdf before TDE, none after | PASS | `before_tde: 600 plaintext '@example.com' strings in ClinicLab.mdf after_tde: 0 plaintext '` |
| T19 | No plaintext SSN column left; 600 encrypted SSNs | PASS | `none/600` |
| T20 | Registration reveals an SSN in its clinic, and the reveal is logged | PASS | `6 MRN0000006 906-42-0186` |
| T21 | Registration is refused an SSN outside its clinic | PASS | `Msg 50002, Level 16, State 1, Server 2a34309c7580, Procedure phi.usp_RevealSSN, Line 18 Ca` |
| T22 | A reveal without a reason is refused | PASS | `Msg 50001, Level 16, State 1, Server 2a34309c7580, Procedure phi.usp_RevealSSN, Line 12 A ` |
| T23 | Clinicians cannot call the SSN reveal procedure | PASS | `Msg 229, Level 14, State 5, Server 2a34309c7580, Procedure phi.usp_RevealSSN, Line 1 The E` |
| T24 | Ciphertext copied to another patient's row does not decrypt (authenticator) | PASS | `NULL` |
| T25 | Latest ClinicLab backup is encrypted with AES 256 | PASS | `aes_256 CERTIFICATE` |
| T26 | Encrypted backup restored and checked: 600 patients, 1800 encounters | PASS | `restore test 600 1800` |
| T27 | Audit captured the password spray (10+ failed logins) | PASS | `12` |
| T28 | Audit captured billing's denied PHI reads | PASS | `3` |
| T29 | Audit captured the backdoor sysadmin grant | PASS | `1` |
| T30 | Report raised the password spray alert | PASS | `1` |
| T31 | Report raised the backdoor sysadmin alert | PASS | `1` |
| T32 | Report flagged the denied privilege escalation | PASS | `2` |
| T33 | Report flagged the out-of-clinic SSN request | PASS | `1` |
| T34 | Report's scan caught the backdoor (C13 FAIL) | PASS | `1` |
| T35 | Response removed the backdoor login | PASS | `gone` |
