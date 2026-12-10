/*
  80_respond.sql
  Response to the report's HIGH alerts (see docs/incident-runbook.md):
    1. Contain: kill the backdoor login's sessions, remove it from sysadmin, disable it.
    2. Preserve: the audit files are left untouched as evidence.
    3. Eradicate: drop the login once its activity has been reviewed.
  In a real incident the compromised lab_dba password is also rotated and its
  recent activity reviewed; the lab skips the rotation so the run can continue.
  Run as lab_dba.
*/
SET NOCOUNT ON;
USE master;
GO
DECLARE @kill nvarchar(max) = N'';
SELECT @kill += N'KILL ' + CAST(session_id AS nvarchar(6)) + N'; '
FROM sys.dm_exec_sessions WHERE login_name = 'backdoor_svc';
EXEC (@kill);

IF IS_SRVROLEMEMBER('sysadmin', 'backdoor_svc') = 1
    ALTER SERVER ROLE sysadmin DROP MEMBER backdoor_svc;
IF SUSER_ID('backdoor_svc') IS NOT NULL
BEGIN
    ALTER LOGIN backdoor_svc DISABLE;
    PRINT 'Contained: backdoor_svc removed from sysadmin and disabled.';
    /* activity review: everything the login did, from the audit trail */
    SELECT CONVERT(varchar(19), event_time_local, 120) AS event_time, action_name, succeeded, object_name
    FROM SecOps.dbo.vAuditEvents
    WHERE server_principal_name = 'backdoor_svc' OR target_principal = 'backdoor_svc' OR object_name = 'backdoor_svc'
    ORDER BY event_time;
    DROP LOGIN backdoor_svc;
    PRINT 'Eradicated: backdoor_svc dropped.';
END
GO
