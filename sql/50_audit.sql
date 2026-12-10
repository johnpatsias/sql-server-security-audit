/*
  50_audit.sql
  SQL Server Audit, written to .sqlaudit files the security report reads:
    * Server level: failed logins, logins created or changed, role membership
      changes, permission changes, server setting changes, changes to the audit itself
    * ClinicLab: every SELECT / INSERT / UPDATE / DELETE on the phi schema (allowed
      or denied), every SSN reveal, and permission changes inside the database
  Run as lab_dba.  sqlcmd variable: AuditPath (folder must exist and be writable by SQL Server)
*/
SET NOCOUNT ON;
USE master;
GO
IF EXISTS (SELECT 1 FROM sys.server_audit_specifications WHERE name = 'Clinic_ServerSpec')
BEGIN
    ALTER SERVER AUDIT SPECIFICATION Clinic_ServerSpec WITH (STATE = OFF);
    DROP SERVER AUDIT SPECIFICATION Clinic_ServerSpec;
END
IF EXISTS (SELECT 1 FROM sys.server_audits WHERE name = 'Clinic_Audit')
BEGIN
    ALTER SERVER AUDIT Clinic_Audit WITH (STATE = OFF);
    DROP SERVER AUDIT Clinic_Audit;
END
GO
/* ON_FAILURE = CONTINUE keeps the lab running if the disk fills.
   A production PHI system may prefer FAIL_OPERATION: no audit, no access. */
CREATE SERVER AUDIT Clinic_Audit
TO FILE (FILEPATH = '$(AuditPath)', MAXSIZE = 100 MB, MAX_ROLLOVER_FILES = 20, RESERVE_DISK_SPACE = OFF)
WITH (QUEUE_DELAY = 1000, ON_FAILURE = CONTINUE);
GO
CREATE SERVER AUDIT SPECIFICATION Clinic_ServerSpec
FOR SERVER AUDIT Clinic_Audit
    ADD (FAILED_LOGIN_GROUP),
    ADD (SERVER_PRINCIPAL_CHANGE_GROUP),
    ADD (SERVER_ROLE_MEMBER_CHANGE_GROUP),
    ADD (SERVER_PERMISSION_CHANGE_GROUP),
    ADD (SERVER_OPERATION_GROUP),
    ADD (AUDIT_CHANGE_GROUP),
    ADD (LOGIN_CHANGE_PASSWORD_GROUP),
    ADD (DATABASE_ROLE_MEMBER_CHANGE_GROUP),
    ADD (DATABASE_PRINCIPAL_CHANGE_GROUP),
    ADD (DATABASE_PERMISSION_CHANGE_GROUP),
    ADD (SCHEMA_OBJECT_PERMISSION_CHANGE_GROUP)
WITH (STATE = ON);
GO
ALTER SERVER AUDIT Clinic_Audit WITH (STATE = ON);
GO

USE ClinicLab;
GO
IF EXISTS (SELECT 1 FROM sys.database_audit_specifications WHERE name = 'Clinic_PHI_Spec')
BEGIN
    ALTER DATABASE AUDIT SPECIFICATION Clinic_PHI_Spec WITH (STATE = OFF);
    DROP DATABASE AUDIT SPECIFICATION Clinic_PHI_Spec;
END
GO
CREATE DATABASE AUDIT SPECIFICATION Clinic_PHI_Spec
FOR SERVER AUDIT Clinic_Audit
    ADD (SELECT, INSERT, UPDATE, DELETE ON SCHEMA::phi BY public),
    ADD (SELECT ON OBJECT::billing.vClaimDetail BY public),
    ADD (EXECUTE ON OBJECT::phi.usp_RevealSSN BY public)
WITH (STATE = ON);
GO
SELECT a.name AS audit, a.is_state_enabled, f.log_file_path
FROM sys.server_audits a JOIN sys.server_file_audits f ON f.audit_id = a.audit_id;
GO
