# Shared helpers. Expects C (container name) and the password variables in the environment.
SQLCMD=/opt/mssql-tools18/bin/sqlcmd

# sql <login> <password> [sqlcmd args...]: runs sqlcmd inside the container.
# Passwords travel as environment variables (sqlcmd reads them as scripting
# variables), so they never appear on a command line.
sql() {
  local user="$1" pass="$2"; shift 2
  docker exec -i \
    -e SQLCMDPASSWORD="$pass" \
    -e DbaPassword -e StaffPassword -e AppPassword -e LegacyAppPassword \
    -e MasterKeyPassword -e CertBackupPassword -e AuditPath -e BackupPath \
    "$C" "$SQLCMD" -S localhost -C -U "$user" "$@"
}
as_dba() { sql lab_dba "$DbaPassword" -b "$@"; }
