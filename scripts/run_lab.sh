#!/usr/bin/env bash
# run_lab.sh: builds the whole lab from nothing in a SQL Server 2022 Developer
# container, then runs: baseline scan -> hardening -> encryption -> auditing ->
# attack simulation -> security report -> response -> final scan -> tests.
# Outputs land in results/. Needs Docker and about 2 GB of RAM.
#
# Passwords are generated fresh for every run and never written to disk.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RESULTS="$ROOT/results"
export C="${CONTAINER_NAME:-sqlsec-lab}"
IMAGE="${SQL_IMAGE:-mcr.microsoft.com/mssql/server:2022-latest}"

pw() { echo "Lab#$(openssl rand -hex 12)Aa1"; }
export SA_PW="$(pw)" DbaPassword="$(pw)" StaffPassword="$(pw)" AppPassword="$(pw)"
export LegacyAppPassword="clinic123"            # deliberately weak: the "before" state
export MasterKeyPassword="$(pw)" CertBackupPassword="$(pw)"
export AuditPath="/var/opt/mssql/audit/" BackupPath="/var/opt/mssql/backup/"

mkdir -p "$RESULTS"
step() { printf '\n=== %s ===\n' "$*"; }

source "$ROOT/scripts/lib.sh"

# Count plaintext patient e-mail addresses readable straight from the data file on disk
disk_check() {
  as_dba -d ClinicLab -Q "CHECKPOINT" >/dev/null
  local n; n=$(docker exec "$C" bash -c "grep -a -o '@example.com' /var/opt/mssql/data/ClinicLab.mdf | wc -l")
  echo "$1: $n plaintext '@example.com' strings in ClinicLab.mdf" | tee -a "$RESULTS/tde_disk_check.txt"
}
rm -f "$RESULTS/tde_disk_check.txt"

step "Start SQL Server container ($IMAGE)"
docker rm -f "$C" >/dev/null 2>&1 || true
docker run -d --name "$C" -e ACCEPT_EULA=Y -e MSSQL_PID=Developer \
  -e MSSQL_SA_PASSWORD="$SA_PW" -v "$ROOT:/lab:ro" "$IMAGE" >/dev/null
for i in $(seq 1 60); do
  if sql sa "$SA_PW" -Q "SELECT 1" >/dev/null 2>&1; then break; fi
  sleep 2
done
sql sa "$SA_PW" -h -1 -Q "SET NOCOUNT ON; SELECT @@VERSION" | head -1
docker exec -u 0 "$C" bash -c "mkdir -p $AuditPath $BackupPath && chown mssql $AuditPath $BackupPath"

step "00 Build the lab in its insecure starting state (as sa)"
sql sa "$SA_PW" -b -i /lab/sql/00_setup_lab.sql

step "10 Install the security checks and run the baseline scan"
as_dba -i /lab/sql/10_security_checks.sql
as_dba -d SecOps -W -s ' | ' -Q "EXEC dbo.usp_RunSecurityChecks 'baseline'" | tee "$RESULTS/01_baseline_scan.txt"

step "20-50 Harden, access model, encryption, auditing"
as_dba -i /lab/sql/20_harden.sql
as_dba -i /lab/sql/30_access_model.sql
disk_check before_tde
as_dba -i /lab/sql/40_encryption.sql | tee "$RESULTS/encryption_log.txt"
disk_check after_tde
as_dba -i /lab/sql/50_audit.sql

step "Scan after hardening"
as_dba -d SecOps -W -s ' | ' -Q "EXEC dbo.usp_RunSecurityChecks 'after_hardening'" | tee "$RESULTS/02_after_hardening.txt"

step "60 Attack simulation"
bash "$ROOT/scripts/simulate_attacks.sh" | tee "$RESULTS/03_attack_simulation.txt"
sleep 3   # let the audit queue (QUEUE_DELAY = 1000 ms) flush to disk

step "70 Security report"
as_dba -i /lab/sql/70_security_report.sql
as_dba -d SecOps -W -s ' | ' -Q "EXEC dbo.usp_RunSecurityChecks 'weekly'" > "$RESULTS/03b_weekly_scan.txt"
as_dba -d SecOps -W -s ',' -Q "SET NOCOUNT ON; SELECT CONVERT(varchar(19), event_time_local, 120) AS event_time, action_id, action_name, succeeded, server_principal_name, database_principal_name, target_principal, database_name, schema_name, object_name, client_ip FROM dbo.vAuditEvents ORDER BY event_time" > "$RESULTS/audit_events.csv"
as_dba -d SecOps -y 0 -Q "SET NOCOUNT ON; EXEC dbo.usp_SecurityReport @HoursBack = 24" | tail -n +3 > "$RESULTS/security_report.md"
echo "Wrote results/security_report.md ($(wc -l < "$RESULTS/security_report.md") lines)"

step "80 Respond to the findings, then the final scan"
as_dba -i /lab/sql/80_respond.sql | tee "$RESULTS/04_response.txt"
as_dba -d SecOps -W -s ' | ' -Q "EXEC dbo.usp_RunSecurityChecks 'final'" | tee "$RESULTS/05_final_scan.txt"

step "Tests"
bash "$ROOT/tests/run_tests.sh"

if [[ "${KEEP_CONTAINER:-0}" != "1" ]]; then docker rm -f "$C" >/dev/null; fi
