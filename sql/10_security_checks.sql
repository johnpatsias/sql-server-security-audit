/*
  10_security_checks.sql
  Creates the SecOps database and dbo.usp_RunSecurityChecks: 28 checks based on the
  CIS Microsoft SQL Server 2022 Benchmark plus the clinic's own controls (encryption,
  masking, row-level security, auditing). Each run is stored with a label so the
  "before" and "after" scores can be compared.
  Run as lab_dba.
*/
SET NOCOUNT ON;
USE master;
GO
IF DB_ID('SecOps') IS NULL CREATE DATABASE SecOps;
GO
USE SecOps;
GO
IF OBJECT_ID('dbo.CheckResult') IS NULL
CREATE TABLE dbo.CheckResult (
    RunId     int           NOT NULL,
    RunLabel  varchar(40)   NOT NULL,
    RunAt     datetime2(0)  NOT NULL,
    CheckId   char(3)       NOT NULL,
    Category  varchar(30)   NOT NULL,
    Severity  varchar(6)    NOT NULL,
    Title     varchar(120)  NOT NULL,
    Status    varchar(4)    NOT NULL,   -- PASS / FAIL
    Detail    varchar(400)  NULL,
    Reference varchar(60)   NULL,
    CONSTRAINT PK_CheckResult PRIMARY KEY (RunId, CheckId)
);
GO
CREATE OR ALTER PROCEDURE dbo.usp_RunSecurityChecks
    @RunLabel varchar(40)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @run int = ISNULL((SELECT MAX(RunId) FROM dbo.CheckResult), 0) + 1;
    DECLARE @r TABLE (CheckId char(3), Category varchar(30), Severity varchar(6), Title varchar(120),
                      Pass bit, Detail varchar(400), Reference varchar(60));

    /* --- Surface area: sp_configure options that should be off --- */
    INSERT @r
    SELECT v.id, 'Surface area', v.sev, v.title,
           CASE WHEN CAST(c.value_in_use AS int) = 0 THEN 1 ELSE 0 END,
           c.name + ' = ' + CAST(c.value_in_use AS varchar(5)), v.ref
    FROM (VALUES ('C01','xp_cmdshell',                        'High',   'xp_cmdshell disabled',                       'CIS 2.15'),
                 ('C02','clr enabled',                        'Medium', 'CLR integration disabled',                   'CIS 2.2'),
                 ('C03','Ole Automation Procedures',          'Medium', 'OLE Automation procedures disabled',         'CIS 2.5'),
                 ('C04','Ad Hoc Distributed Queries',         'Medium', 'Ad hoc distributed queries disabled',        'CIS 2.1'),
                 ('C05','cross db ownership chaining',        'Medium', 'Cross-database ownership chaining off',      'CIS 2.3'),
                 ('C06','remote admin connections',           'Low',    'Remote dedicated admin connection off',      'CIS 2.7'),
                 ('C07','scan for startup procs',             'Medium', 'Scan for startup procedures off',            'CIS 2.12'),
                 ('C08','contained database authentication',  'Medium', 'Contained database authentication off',      'CIS 2.17')
         ) v(id, opt, sev, title, ref)
    JOIN sys.configurations c ON c.name = v.opt;

    /* --- Authentication and logins --- */
    INSERT @r SELECT 'C09','Logins','High','sa login disabled',
        CASE WHEN is_disabled = 1 THEN 1 ELSE 0 END, 'principal_id 1 is_disabled = ' + CAST(is_disabled AS varchar(1)), 'CIS 2.13'
    FROM sys.server_principals WHERE principal_id = 1;

    INSERT @r SELECT 'C10','Logins','Low','sa login renamed',
        CASE WHEN name <> 'sa' THEN 1 ELSE 0 END, 'principal_id 1 name = ' + name, 'CIS 2.14'
    FROM sys.server_principals WHERE principal_id = 1;

    INSERT @r SELECT 'C11','Logins','High','All SQL logins enforce password policy',
        CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END,
        'CHECK_POLICY off: ' + ISNULL(STRING_AGG(name, ', '), 'none'), 'CIS 4.3'
    FROM sys.sql_logins WHERE is_policy_checked = 0 AND name NOT LIKE '##%' AND is_disabled = 0;

    INSERT @r SELECT 'C12','Logins','Medium','sysadmin SQL logins enforce password expiration',
        CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END,
        'CHECK_EXPIRATION off: ' + ISNULL(STRING_AGG(l.name, ', '), 'none'), 'CIS 4.2'
    FROM sys.sql_logins l
    WHERE IS_SRVROLEMEMBER('sysadmin', l.name) = 1 AND l.is_expiration_checked = 0
      AND l.is_disabled = 0 AND l.name NOT LIKE '##%';

    INSERT @r SELECT 'C13','Privileged access','High','sysadmin limited to approved accounts',
        CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END,
        'Unapproved sysadmin members: ' + ISNULL(STRING_AGG(p.name, ', '), 'none'), 'CIS 3.x / least privilege'
    FROM sys.server_role_members rm
    JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id AND r.name = 'sysadmin'
    JOIN sys.server_principals p ON p.principal_id = rm.member_principal_id
    WHERE p.principal_id <> 1 AND p.name <> 'lab_dba'
      AND p.name NOT LIKE 'NT SERVICE\%' AND p.name NOT LIKE 'NT AUTHORITY\%' AND p.name NOT LIKE '##%';

    DECLARE @audit TABLE (name sysname, config_value varchar(20));
    INSERT @audit EXEC master.dbo.xp_loginconfig 'audit level';
    INSERT @r SELECT 'C14','Auditing','Medium','Login auditing captures failed logins',
        CASE WHEN config_value IN ('failure','all') THEN 1 ELSE 0 END, 'audit level = ' + config_value, 'CIS 5.3'
    FROM @audit;

    /* --- Database permissions (ClinicLab) --- */
    INSERT @r SELECT 'C15','Database access','High','guest cannot connect to user databases',
        CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END,
        'guest CONNECT in: ' + ISNULL(STRING_AGG(db, ', '), 'none'), 'CIS 3.2'
    FROM (SELECT 'ClinicLab' AS db FROM ClinicLab.sys.database_permissions
          WHERE grantee_principal_id = 2 AND permission_name = 'CONNECT' AND state IN ('G','W')
          UNION ALL
          SELECT 'SecOps' FROM SecOps.sys.database_permissions
          WHERE grantee_principal_id = 2 AND permission_name = 'CONNECT' AND state IN ('G','W')) g;

    INSERT @r SELECT 'C16','Database access','High','TRUSTWORTHY off on user databases',
        CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END,
        'TRUSTWORTHY on: ' + ISNULL(STRING_AGG(name, ', '), 'none'), 'CIS 2.9'
    FROM sys.databases WHERE database_id > 4 AND is_trustworthy_on = 1;

    INSERT @r SELECT 'C17','Database access','High','public role has no rights on clinic data',
        CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END,
        CAST(COUNT(*) AS varchar(5)) + ' grant(s) to public on schemas or user tables', 'CIS 3.x / HIPAA 164.312(a)(1)'
    FROM ClinicLab.sys.database_permissions dp
    LEFT JOIN ClinicLab.sys.objects o ON dp.class = 1 AND o.object_id = dp.major_id
    WHERE dp.grantee_principal_id = 0 AND dp.state IN ('G','W')
      AND (dp.class = 3 OR (dp.class = 1 AND o.is_ms_shipped = 0));

    INSERT @r SELECT 'C18','Privileged access','High','db_owner holds only dbo',
        CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END,
        'Extra db_owner members: ' + ISNULL(STRING_AGG(m.name, ', '), 'none'), 'Least privilege'
    FROM ClinicLab.sys.database_role_members rm
    JOIN ClinicLab.sys.database_principals r ON r.principal_id = rm.role_principal_id AND r.name = 'db_owner'
    JOIN ClinicLab.sys.database_principals m ON m.principal_id = rm.member_principal_id
    WHERE m.name <> 'dbo';

    INSERT @r SELECT 'C19','Database access','Medium','No orphaned database users',
        CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END,
        'Orphaned: ' + ISNULL(STRING_AGG(dp.name, ', '), 'none'), 'CIS 3.3'
    FROM ClinicLab.sys.database_principals dp
    WHERE dp.type = 'S' AND dp.authentication_type = 1
      AND dp.sid NOT IN (SELECT sid FROM sys.server_principals);

    INSERT @r SELECT 'C20','Database access','High','Row-level security on patient tables',
        CASE WHEN COUNT(DISTINCT sp.target_object_id) >= 2 THEN 1 ELSE 0 END,
        CAST(COUNT(DISTINCT sp.target_object_id) AS varchar(3)) + ' of 2 PHI tables filtered by an enabled policy', 'HIPAA 164.312(a)(1)'
    FROM ClinicLab.sys.security_policies p
    JOIN ClinicLab.sys.security_predicates sp ON sp.object_id = p.object_id
    WHERE p.is_enabled = 1
      AND sp.target_object_id IN (OBJECT_ID('ClinicLab.phi.Patient'), OBJECT_ID('ClinicLab.phi.Encounter'));

    INSERT @r SELECT 'C21','Database access','Medium','Dynamic data masking on contact fields',
        CASE WHEN COUNT(*) >= 3 THEN 1 ELSE 0 END,
        CAST(COUNT(*) AS varchar(3)) + ' masked column(s)', 'HIPAA minimum necessary'
    FROM ClinicLab.sys.masked_columns WHERE is_masked = 1;

    /* --- Encryption --- */
    INSERT @r SELECT 'C22','Encryption','High','TDE encrypts ClinicLab at rest',
        CASE WHEN MAX(CASE WHEN encryption_state = 3 THEN 1 ELSE 0 END) = 1 THEN 1 ELSE 0 END,
        'encryption_state = ' + ISNULL(CAST(MAX(encryption_state) AS varchar(2)), 'none'), 'HIPAA 164.312(a)(2)(iv)'
    FROM sys.dm_database_encryption_keys WHERE database_id = DB_ID('ClinicLab');

    INSERT @r SELECT 'C23','Encryption','High','TDE certificate and key backed up',
        CASE WHEN COUNT(*) = 1 THEN 1 ELSE 0 END,
        ISNULL(MAX(c.name) + ' last backed up ' + CONVERT(varchar(19), MAX(c.pvt_key_last_backup_date), 120), 'no backed-up TDE certificate'),
        'Recoverability'
    FROM sys.dm_database_encryption_keys k
    JOIN master.sys.certificates c ON c.thumbprint = k.encryptor_thumbprint
    WHERE k.database_id = DB_ID('ClinicLab') AND c.pvt_key_last_backup_date IS NOT NULL;

    INSERT @r SELECT 'C24','Encryption','High','No SSN stored in plaintext',
        CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END,
        'Plaintext SSN columns: ' + ISNULL(STRING_AGG(TABLE_SCHEMA + '.' + TABLE_NAME + '.' + COLUMN_NAME, ', '), 'none'),
        'HIPAA 164.312(a)(2)(iv)'
    FROM ClinicLab.INFORMATION_SCHEMA.COLUMNS
    WHERE COLUMN_NAME LIKE '%SSN%' AND DATA_TYPE IN ('char','varchar','nchar','nvarchar')
      AND CHARACTER_MAXIMUM_LENGTH >= 9;   -- a last-4 column cannot hold a full SSN

    INSERT @r SELECT 'C25','Encryption','High','Latest full backup is encrypted and under 7 days old',
        CASE WHEN MAX(CASE WHEN b.key_algorithm IS NOT NULL AND b.backup_finish_date > DATEADD(day,-7,GETDATE()) THEN 1 ELSE 0 END) = 1 THEN 1 ELSE 0 END,
        ISNULL('last full ' + CONVERT(varchar(19), MAX(b.backup_finish_date), 120) + ', algorithm ' + ISNULL(MAX(b.key_algorithm), 'none'), 'no full backup'),
        'HIPAA 164.308(a)(7)'
    FROM msdb.dbo.backupset b
    WHERE b.database_name = 'ClinicLab' AND b.type = 'D'
      AND b.backup_set_id = (SELECT MAX(backup_set_id) FROM msdb.dbo.backupset WHERE database_name = 'ClinicLab' AND type = 'D');

    INSERT @r SELECT 'C26','Encryption','Medium','Client connections are encrypted (TLS)',
        CASE WHEN SUM(CASE WHEN c.encrypt_option = 'TRUE' THEN 0 ELSE 1 END) = 0 THEN 1 ELSE 0 END,
        CAST(SUM(CASE WHEN c.encrypt_option = 'TRUE' THEN 1 ELSE 0 END) AS varchar(5)) + ' of ' + CAST(COUNT(*) AS varchar(5)) + ' connections encrypted',
        'HIPAA 164.312(e)(1)'
    FROM sys.dm_exec_connections c
    JOIN sys.dm_exec_sessions s ON s.session_id = c.session_id
    WHERE s.is_user_process = 1 AND c.net_transport = 'TCP';

    /* --- Auditing --- */
    INSERT @r SELECT 'C27','Auditing','High','Server audit on: failed logins and role changes',
        CASE WHEN COUNT(DISTINCT d.audit_action_name) = 2 THEN 1 ELSE 0 END,
        CAST(COUNT(DISTINCT d.audit_action_name) AS varchar(2)) + ' of 2 required action groups in an enabled audit', 'CIS 5.4 / HIPAA 164.312(b)'
    FROM sys.server_audits a
    JOIN sys.server_audit_specifications s ON s.audit_guid = a.audit_guid AND s.is_state_enabled = 1
    JOIN sys.server_audit_specification_details d ON d.server_specification_id = s.server_specification_id
    WHERE a.is_state_enabled = 1
      AND d.audit_action_name IN ('FAILED_LOGIN_GROUP','SERVER_ROLE_MEMBER_CHANGE_GROUP');

    INSERT @r SELECT 'C28','Auditing','High','Reads of PHI are audited',
        CASE WHEN COUNT(*) >= 1 THEN 1 ELSE 0 END,
        CAST(COUNT(*) AS varchar(3)) + ' SELECT audit action(s) on schema phi', 'HIPAA 164.312(b)'
    FROM ClinicLab.sys.database_audit_specifications s
    JOIN ClinicLab.sys.database_audit_specification_details d ON d.database_specification_id = s.database_specification_id
    WHERE s.is_state_enabled = 1 AND d.audit_action_name = 'SELECT'
      AND d.class_desc = 'SCHEMA' AND d.major_id = (SELECT schema_id FROM ClinicLab.sys.schemas WHERE name = 'phi');

    INSERT dbo.CheckResult (RunId, RunLabel, RunAt, CheckId, Category, Severity, Title, Status, Detail, Reference)
    SELECT @run, @RunLabel, SYSDATETIME(), CheckId, Category, Severity, Title,
           CASE WHEN Pass = 1 THEN 'PASS' ELSE 'FAIL' END, Detail, Reference
    FROM @r;

    SELECT @RunLabel AS RunLabel,
           SUM(CASE WHEN Status = 'PASS' THEN 1 ELSE 0 END) AS Passed,
           COUNT(*) AS Total,
           CAST(100.0 * SUM(CASE WHEN Status = 'PASS' THEN 1 ELSE 0 END) / COUNT(*) AS decimal(5,1)) AS ScorePct
    FROM dbo.CheckResult WHERE RunId = @run;

    SELECT CheckId, Severity, Status, Title, Detail
    FROM dbo.CheckResult WHERE RunId = @run ORDER BY CheckId;
END
GO
