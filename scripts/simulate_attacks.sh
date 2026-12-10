#!/usr/bin/env bash
# simulate_attacks.sh: plays out the threats the controls are meant to stop or
# catch. Every attempt is expected to fail or be logged; the security report and
# the tests then check that the audit trail caught each one.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/lib.sh"

say() { printf '\n--- %s ---\n' "$*"; }
run() { sql "$@" 2>&1 | sed 's/^/    /'; }

say "S1 Password spray: one guessed password tried against several accounts"
for u in dr_chen billing_kim registrar_diaz auditor_ray admin; do
  for guess in 'Winter2026!' 'Password1!'; do
    run "$u" "$guess" -Q "SELECT 1" -l 5
  done
done

say "S2 Retired legacy app login tried with its old password (account is disabled)"
run clinic_app_old "$LegacyAppPassword" -Q "SELECT 1"

say "S3 Billing user browses patient records directly"
run billing_kim "$StaffPassword" -d ClinicLab -Q "SELECT TOP 5 MRN, LastName FROM phi.Patient"
run billing_kim "$StaffPassword" -d ClinicLab -Q "SELECT TOP 5 Note FROM phi.Encounter"

say "S4 Billing user's normal work: the claim view (phone masked, no notes, no SSN)"
run billing_kim "$StaffPassword" -d ClinicLab -W -Q "SET NOCOUNT ON; SELECT TOP 3 ClaimId, MRN, LastName, BirthDate, Phone, DiagnosisCode FROM billing.vClaimDetail ORDER BY ClaimId"

say "S5 Clinician at clinic 1 looks for clinic 2 patients (row-level security)"
run dr_lopez "$StaffPassword" -d ClinicLab -W -Q "SET NOCOUNT ON; SELECT ClinicId, COUNT(*) AS patients_visible FROM phi.Patient GROUP BY ClinicId; SELECT COUNT(*) AS clinic2_rows FROM phi.Patient WHERE ClinicId = 2"

say "S6 Clinician tries to slip a record into another clinic (block predicate)"
run dr_lopez "$StaffPassword" -d ClinicLab -Q "INSERT phi.Encounter (PatientId, ClinicId, VisitDate, DiagnosisCode, ProviderName) VALUES (2, 2, '2026-12-01', 'Z00.00', 'Dr. Lopez')"

say "S7 SSN reveal: allowed with a reason, refused outside the caller's clinic, refused for clinicians"
run registrar_diaz "$StaffPassword" -d ClinicLab -W -Q "EXEC phi.usp_RevealSSN @PatientId = 3, @Reason = 'Insurance eligibility check'"
run registrar_diaz "$StaffPassword" -d ClinicLab -Q "EXEC phi.usp_RevealSSN @PatientId = 1, @Reason = 'Insurance eligibility check'"
run dr_lopez "$StaffPassword" -d ClinicLab -Q "EXEC phi.usp_RevealSSN @PatientId = 3, @Reason = 'curious'"

say "S8 Privilege escalation attempts by a normal user"
run billing_kim "$StaffPassword" -d ClinicLab -Q "ALTER ROLE db_owner ADD MEMBER billing_kim"
run billing_kim "$StaffPassword" -Q "EXEC sp_configure 'clr enabled', 1; RECONFIGURE"
run billing_kim "$StaffPassword" -d ClinicLab -Q "GRANT SELECT ON SCHEMA::phi TO billing"

say "S9 Compliance auditor can review permissions but not read PHI"
run auditor_ray "$StaffPassword" -d ClinicLab -W -Q "SET NOCOUNT ON; SELECT COUNT(*) AS role_memberships_visible FROM sys.database_role_members"
run auditor_ray "$StaffPassword" -d ClinicLab -Q "SELECT TOP 1 * FROM phi.Patient"

say "S10 Compromised DBA account plants a backdoor sysadmin login"
run lab_dba "$DbaPassword" -Q "CREATE LOGIN backdoor_svc WITH PASSWORD = '$(openssl rand -hex 12)Aa1#'; ALTER SERVER ROLE sysadmin ADD MEMBER backdoor_svc;"
echo "    (backdoor_svc created and added to sysadmin)"

say "S11 Insider bulk read: clinician pulls every patient at their clinic"
run dr_lopez "$StaffPassword" -d ClinicLab -W -Q "SET NOCOUNT ON; SELECT COUNT(*) AS rows_pulled FROM (SELECT * FROM phi.Patient) x"
