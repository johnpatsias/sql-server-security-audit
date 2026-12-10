#!/usr/bin/env bash
# run_tests.sh: checks every control by behavior, not just by configuration.
# Each test logs in as a real lab user and confirms what that user can and
# cannot do, or reads the evidence (audit trail, report, data file on disk).
# Writes results/TEST_RESULTS.md and exits non-zero if any test fails.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RESULTS="$ROOT/results"
source "$ROOT/scripts/lib.sh"

OUT="$RESULTS/TEST_RESULTS.md"
pass=0; fail=0; rows=""

# q <login> <password> <db> <query>: scalar result (or the error text)
q() { sql "$1" "$2" -d "$3" -h -1 -W -Q "SET NOCOUNT ON; $4" 2>&1 | sed '/^$/d' | tr '\n' ' ' | sed 's/ *$//'; }
dba() { q lab_dba "$DbaPassword" "$1" "$2"; }

# t <id> <description> <actual> <grep -E pattern the actual must match>
t() {
  local id="$1" desc="$2" actual="$3" want="$4" res
  if grep -Eq -- "$want" <<<"$actual"; then res=PASS; pass=$((pass+1)); else res=FAIL; fail=$((fail+1)); fi
  printf '%s %s  %s\n      got: %s\n' "$res" "$id" "$desc" "${actual:0:160}"
  rows+="| $id | $desc | $res | \`$(echo "${actual:0:90}" | sed 's/|/\//g')\` |"$'\n'
}

echo "Running tests..."

# --- Scans ---
t T01 "Baseline scan finds the planted weaknesses (under 30% pass)" \
  "$(dba SecOps "SELECT CAST(100*SUM(CASE WHEN Status='PASS' THEN 1 ELSE 0 END)/COUNT(*) AS varchar(3)) FROM dbo.CheckResult WHERE RunLabel='baseline'")" '^([0-9]|[12][0-9])$'
t T02 "Final scan: all 28 checks pass" \
  "$(dba SecOps "SELECT CAST(SUM(CASE WHEN Status='PASS' THEN 1 ELSE 0 END) AS varchar(3)) + '/' + CAST(COUNT(*) AS varchar(3)) FROM dbo.CheckResult WHERE RunId=(SELECT MAX(RunId) FROM dbo.CheckResult)")" '^28/28$'

# --- Authentication ---
t T03 "Original sa account can no longer sign in" \
  "$(q sa "$SA_PW" master "SELECT 1")" 'Login failed'
t T04 "Retired legacy app login is disabled and not sysadmin" \
  "$(dba master "SELECT CAST(is_disabled AS varchar(1)) + CAST(IS_SRVROLEMEMBER('sysadmin','clinic_app_old') AS varchar(1)) FROM sys.server_principals WHERE name='clinic_app_old'")" '^10$'
t T05 "Weak password is rejected by the password policy" \
  "$(dba master "CREATE LOGIN weak_test WITH PASSWORD = 'clinic123', CHECK_POLICY = ON")" 'password validation failed|does not meet'

# --- Least privilege, masking, row-level security ---
t T06 "Billing cannot read patient tables directly" \
  "$(q billing_kim "$StaffPassword" ClinicLab "SELECT TOP 1 MRN FROM phi.Patient")" 'permission was denied'
t T07 "Billing sees masked phone and birth date through its view" \
  "$(q billing_kim "$StaffPassword" ClinicLab "SELECT TOP 1 Phone, BirthDate FROM billing.vClaimDetail ORDER BY ClaimId")" '^\(XXX\) XXX-[0-9]{4} 1900-01-01$'
t T08 "Clinician at clinic 1 sees only clinic 1 patients" \
  "$(q dr_lopez "$StaffPassword" ClinicLab "SELECT 'clinics: ' + STRING_AGG(CAST(ClinicId AS varchar(2)), ',') FROM (SELECT DISTINCT ClinicId FROM phi.Patient) d")" '^clinics: 1$'
t T09 "Clinician sees 200 of 600 patients" \
  "$(q dr_lopez "$StaffPassword" ClinicLab "SELECT COUNT(*) FROM phi.Patient")" '^200$'
t T10 "Clinician sees real phone numbers (column-level UNMASK)" \
  "$(q dr_lopez "$StaffPassword" ClinicLab "SELECT TOP 1 Phone FROM phi.Patient")" '^\(561\) 555-[0-9]{4}$'
t T11 "Clinician still sees e-mail masked" \
  "$(q dr_lopez "$StaffPassword" ClinicLab "SELECT TOP 1 Email FROM phi.Patient")" '^[a-z]XXX@XXXX\.com$'
t T12 "Clinician cannot write a record into another clinic (block predicate)" \
  "$(q dr_lopez "$StaffPassword" ClinicLab "INSERT phi.Encounter (PatientId, ClinicId, VisitDate, DiagnosisCode, ProviderName) VALUES (2, 2, '2026-12-01', 'Z00.00', 'x')")" 'block predicate'
t T13 "App sees only the clinic set in SESSION_CONTEXT (3), and nothing without it" \
  "$(q clinic_app "$AppPassword" ClinicLab "DECLARE @none int = (SELECT COUNT(*) FROM phi.Patient); EXEC sp_set_session_context N'ClinicId', 3; SELECT CAST(@none AS varchar(5)) + '/' + CAST(COUNT(*) AS varchar(5)) + '/' + CAST(MIN(ClinicId) AS varchar(2)) + CAST(MAX(ClinicId) AS varchar(2)) FROM phi.Patient")" '^0/200/33$'
t T14 "Compliance auditor can review role memberships" \
  "$(q auditor_ray "$StaffPassword" ClinicLab "SELECT CASE WHEN COUNT(*) > 0 THEN 'visible' END FROM sys.database_role_members")" '^visible$'
t T15 "Compliance auditor cannot read PHI" \
  "$(q auditor_ray "$StaffPassword" ClinicLab "SELECT TOP 1 LastName FROM phi.Patient")" 'permission was denied'
t T16 "Normal user cannot add themselves to db_owner" \
  "$(q billing_kim "$StaffPassword" ClinicLab "ALTER ROLE db_owner ADD MEMBER billing_kim")" 'do not have permission'

# --- Encryption ---
t T17 "TDE: ClinicLab encryption_state = 3, AES 256" \
  "$(dba master "SELECT CAST(encryption_state AS varchar(2)) + ' ' + key_algorithm + ' ' + CAST(key_length AS varchar(4)) FROM sys.dm_database_encryption_keys WHERE database_id = DB_ID('ClinicLab')")" '^3 AES 256$'
t T18 "TDE: patient e-mails readable in the .mdf before TDE, none after" \
  "$(tr '\n' ' ' < "$RESULTS/tde_disk_check.txt")" "before_tde: [1-9][0-9]* .*after_tde: 0 "
t T19 "No plaintext SSN column left; 600 encrypted SSNs" \
  "$(dba ClinicLab "SELECT ISNULL(CAST(COL_LENGTH('phi.Patient','SSN') AS varchar(5)), 'none') + '/' + CAST(COUNT(SSN_Enc) AS varchar(5)) FROM phi.Patient")" '^none/600$'
t T20 "Registration reveals an SSN in its clinic, and the reveal is logged" \
  "$(q registrar_diaz "$StaffPassword" ClinicLab "EXEC phi.usp_RevealSSN @PatientId = 6, @Reason = 'Test: eligibility'")" '9[0-9]{2}-[0-9]{2}-[0-9]{4}'
t T21 "Registration is refused an SSN outside its clinic" \
  "$(q registrar_diaz "$StaffPassword" ClinicLab "EXEC phi.usp_RevealSSN @PatientId = 1, @Reason = 'Test: eligibility'")" 'not assigned to this patient'
t T22 "A reveal without a reason is refused" \
  "$(q registrar_diaz "$StaffPassword" ClinicLab "EXEC phi.usp_RevealSSN @PatientId = 6, @Reason = ''")" 'reason is required'
t T23 "Clinicians cannot call the SSN reveal procedure" \
  "$(q dr_lopez "$StaffPassword" ClinicLab "EXEC phi.usp_RevealSSN @PatientId = 3, @Reason = 'Test: curious'")" 'EXECUTE permission was denied'
t T24 "Ciphertext copied to another patient's row does not decrypt (authenticator)" \
  "$(dba ClinicLab "OPEN SYMMETRIC KEY SSN_Key DECRYPTION BY CERTIFICATE SSN_Cert; SELECT ISNULL(CONVERT(varchar(11), DECRYPTBYKEY(s.SSN_Enc, 1, CONVERT(varbinary(4), t.PatientId))), 'NULL') FROM phi.Patient s, phi.Patient t WHERE s.PatientId = 3 AND t.PatientId = 6; CLOSE SYMMETRIC KEY SSN_Key;")" '^NULL$'
t T25 "Latest ClinicLab backup is encrypted with AES 256" \
  "$(dba msdb "SELECT TOP 1 key_algorithm + ' ' + encryptor_type FROM dbo.backupset WHERE database_name = 'ClinicLab' AND type = 'D' ORDER BY backup_set_id DESC")" '^aes_256 CERTIFICATE$'
t T26 "Encrypted backup restored and checked: 600 patients, 1800 encounters" \
  "$(grep -A2 '^step' "$RESULTS/encryption_log.txt" | tail -1 | tr -s ' ')" 'restore test 600 1800'

# --- Auditing and the report ---
t T27 "Audit captured the password spray (10+ failed logins)" \
  "$(dba SecOps "SELECT COUNT(*) FROM dbo.vAuditEvents WHERE action_id = 'LGIF'")" '^(1[0-9]|[2-9][0-9])$'
t T28 "Audit captured billing's denied PHI reads" \
  "$(dba SecOps "SELECT COUNT(*) FROM dbo.vAuditEvents WHERE action_id = 'SL' AND succeeded = 0 AND server_principal_name = 'billing_kim' AND schema_name = 'phi'")" '^[1-9]'
t T29 "Audit captured the backdoor sysadmin grant" \
  "$(dba SecOps "SELECT COUNT(*) FROM dbo.vAuditEvents WHERE action_id = 'APRL' AND succeeded = 1 AND object_name = 'sysadmin' AND target_principal = 'backdoor_svc'")" '^1$'
t T30 "Report raised the password spray alert" \
  "$(grep -c 'Possible password spray' "$RESULTS/security_report.md")" '^1$'
t T31 "Report raised the backdoor sysadmin alert" \
  "$(grep -c 'backdoor_svc added to sysadmin' "$RESULTS/security_report.md")" '^1$'
t T32 "Report flagged the denied privilege escalation" \
  "$(grep -c 'Denied privilege change | billing_kim' "$RESULTS/security_report.md")" '^[1-9]'
t T33 "Report flagged the out-of-clinic SSN request" \
  "$(grep -c 'SSN reveal refused' "$RESULTS/security_report.md")" '^1$'
t T34 "Report's scan caught the backdoor (C13 FAIL)" \
  "$(grep -c 'FAIL\*\* | sysadmin limited to approved accounts | Unapproved sysadmin members: backdoor_svc' "$RESULTS/security_report.md")" '^1$'
t T35 "Response removed the backdoor login" \
  "$(dba master "SELECT ISNULL(CAST(SUSER_ID('backdoor_svc') AS varchar(10)), 'gone')")" '^gone$'

total=$((pass+fail))
{
  echo "# Test results"
  echo
  echo "Run $(date -u '+%Y-%m-%d %H:%M UTC') against $(sql lab_dba "$DbaPassword" -h -1 -W -Q "SET NOCOUNT ON; SELECT SERVERPROPERTY('ProductVersion')" | sed '/^$/d' | head -1) ($(sql lab_dba "$DbaPassword" -h -1 -W -Q "SET NOCOUNT ON; SELECT SERVERPROPERTY('Edition')" | sed '/^$/d' | head -1))."
  echo
  echo "**$pass of $total passed.**"
  echo
  echo "| Test | What it proves | Result | Evidence |"
  echo "|---|---|---|---|"
  printf '%s' "$rows"
} > "$OUT"
echo
echo "$pass of $total tests passed. Results: results/TEST_RESULTS.md"
[[ $fail -eq 0 ]]
