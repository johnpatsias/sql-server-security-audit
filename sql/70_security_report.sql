/*
  70_security_report.sql
  Automated security report. dbo.vAuditEvents reads the SQL Server Audit files;
  dbo.usp_SecurityReport turns the last N hours of events plus the latest scan into
  a Markdown report with alerts, PHI access by person and the privileged account list.
  Schedule it weekly with SQL Server Agent (sample job at the bottom) or any scheduler.
  Run as lab_dba.  sqlcmd variable: AuditPath
*/
SET NOCOUNT ON;
USE SecOps;
GO
CREATE OR ALTER VIEW dbo.vAuditEvents
AS
SELECT DATEADD(minute, DATEDIFF(minute, GETUTCDATE(), GETDATE()), f.event_time) AS event_time_local,
       f.event_time,
       f.action_id,
       a.name                                  AS action_name,
       f.succeeded,
       f.class_type,
       f.server_principal_name,
       f.session_server_principal_name,        -- the login that opened the session (the real person behind EXECUTE AS)
       f.database_principal_name,
       COALESCE(NULLIF(f.target_server_principal_name, ''), NULLIF(f.target_database_principal_name, '')) AS target_principal,
       f.database_name,
       f.schema_name,
       f.object_name,
       f.client_ip,
       f.application_name,
       f.statement,
       f.additional_information
FROM sys.fn_get_audit_file('$(AuditPath)*.sqlaudit', DEFAULT, DEFAULT) f
LEFT JOIN (SELECT DISTINCT action_id, name FROM sys.dm_audit_actions WHERE action_in_log = 1) a
       ON a.action_id = f.action_id;
GO

CREATE OR ALTER PROCEDURE dbo.usp_SecurityReport
    @HoursBack int = 168          -- default: the last 7 days
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @since datetime2 = DATEADD(hour, -@HoursBack, SYSUTCDATETIME());
    DECLARE @md TABLE (n int IDENTITY(1,1), line nvarchar(max));
    DECLARE @alerts int = 0;

    SELECT * INTO #ev FROM dbo.vAuditEvents WHERE event_time >= @since;

    DECLARE @run int = (SELECT MAX(RunId) FROM dbo.CheckResult);

    INSERT @md(line) VALUES
        (N'# Weekly database security report: ClinicLab'),
        (N''),
        (N'Generated ' + CONVERT(nvarchar(19), SYSDATETIME(), 120) + N' on ' + @@SERVERNAME
           + N'. Window: last ' + CAST(@HoursBack AS nvarchar(5)) + N' hours. Audit events in window: '
           + CAST((SELECT COUNT(*) FROM #ev) AS nvarchar(10)) + N'.'),
        (N'');

    /* ---------------- Alerts ---------------- */
    DECLARE @a TABLE (sev nvarchar(6), alert nvarchar(80), detail nvarchar(max), ord int);

    /* A1: password spraying / brute force: many failed logins from one source */
    INSERT @a
    SELECT 'HIGH', 'Possible password spray',
           CAST(COUNT(*) AS nvarchar(6)) + ' failed logins against ' + CAST(COUNT(DISTINCT server_principal_name) AS nvarchar(6))
             + ' accounts from ' + ISNULL(client_ip, '?') + ': '
             + (SELECT STRING_AGG(CAST(u AS nvarchar(max)), ', ') WITHIN GROUP (ORDER BY u)
                FROM (SELECT DISTINCT server_principal_name AS u FROM #ev e2 WHERE e2.action_id = 'LGIF' AND ISNULL(e2.client_ip, '') = ISNULL(x.client_ip, '')) d),
           1
    FROM #ev x WHERE action_id = 'LGIF'
    GROUP BY client_ip
    HAVING COUNT(*) >= 5 OR COUNT(DISTINCT server_principal_name) >= 3;

    /* A2: sign-in attempts on disabled accounts (retired credentials still in use somewhere) */
    INSERT @a
    SELECT 'MEDIUM', 'Disabled account sign-in attempt',
           server_principal_name + ' tried ' + CAST(COUNT(*) AS nvarchar(6)) + ' time(s) from ' + ISNULL(MAX(client_ip), '?'),
           2
    FROM #ev WHERE action_id = 'LGIF' AND (statement LIKE '%disabled%' OR additional_information LIKE '%disabled%')
    GROUP BY server_principal_name;

    /* A3: anyone added to a privileged role */
    INSERT @a
    SELECT 'HIGH', 'Added to privileged role',
           ISNULL(target_principal, '?') + ' added to ' + object_name + ' by ' + server_principal_name
             + ' at ' + CONVERT(nvarchar(19), event_time_local, 120),
           3
    FROM #ev
    WHERE action_id = 'APRL' AND succeeded = 1
      AND object_name IN ('sysadmin','securityadmin','serveradmin','setupadmin','db_owner','db_securityadmin','db_accessadmin','db_ddladmin');

    /* A4: new logins */
    INSERT @a
    SELECT 'MEDIUM', 'New login created',
           object_name + ' created by ' + server_principal_name + ' at ' + CONVERT(nvarchar(19), event_time_local, 120),
           4
    FROM #ev WHERE action_id = 'CR' AND class_type = 'SL' AND succeeded = 1;

    /* A5: denied attempts to change roles, permissions or server settings */
    INSERT @a
    SELECT 'HIGH', 'Denied privilege change',
           server_principal_name + ': ' + LEFT(REPLACE(REPLACE(statement, CHAR(13), ' '), CHAR(10), ' '), 120),
           5
    FROM #ev
    WHERE succeeded = 0 AND action_id NOT IN ('LGIF','SL','IN','UP','DL','EX');

    /* A6: denied reads or changes of PHI */
    INSERT @a
    SELECT 'MEDIUM', 'Denied PHI access',
           ISNULL(NULLIF(database_principal_name, ''), server_principal_name) + ' denied ' + CAST(COUNT(*) AS nvarchar(6)) + ' time(s) on '
             + STRING_AGG(CAST(schema_name + '.' + object_name AS nvarchar(max)), ', '),
           6
    FROM #ev
    WHERE succeeded = 0 AND action_id IN ('SL','IN','UP','DL','EX') AND database_name = 'ClinicLab'
    GROUP BY ISNULL(NULLIF(database_principal_name, ''), server_principal_name);

    /* A7: SSN reveals refused because the patient is outside the caller's clinic */
    INSERT @a
    SELECT 'MEDIUM', 'SSN reveal refused',
           LoginName + ' asked for ' + CAST(COUNT(*) AS nvarchar(6)) + ' SSN(s) outside their clinic (patient '
             + STRING_AGG(CAST(PatientId AS nvarchar(10)), ', ') + ')',
           7
    FROM ClinicLab.dbo.ops_SsnRevealLog
    WHERE Outcome <> 'REVEALED' AND RevealedAt >= DATEADD(hour, -@HoursBack, SYSDATETIME())
    GROUP BY LoginName;

    SET @alerts = (SELECT COUNT(*) FROM @a);
    INSERT @md(line) VALUES (N'## Alerts (' + CAST(@alerts AS nvarchar(5)) + N')'), (N'');
    IF @alerts = 0
        INSERT @md(line) VALUES (N'No alerts in this window.');
    ELSE
    BEGIN
        INSERT @md(line) VALUES (N'| Severity | Alert | Detail |'), (N'|---|---|---|');
        INSERT @md(line)
        SELECT N'| ' + sev + N' | ' + alert + N' | ' + REPLACE(detail, '|', '/') + N' |'
        FROM @a ORDER BY CASE sev WHEN 'HIGH' THEN 1 ELSE 2 END, ord;
    END
    INSERT @md(line) VALUES (N'');

    /* ---------------- SSN reveals ---------------- */
    INSERT @md(line) VALUES (N'## SSN reveal requests'), (N''), (N'| When | Who | Patient | Outcome | Reason |'), (N'|---|---|---|---|---|');
    INSERT @md(line)
    SELECT N'| ' + CONVERT(nvarchar(19), RevealedAt, 120) + N' | ' + LoginName + N' | ' + CAST(PatientId AS nvarchar(10)) + N' | ' + Outcome + N' | ' + Reason + N' |'
    FROM ClinicLab.dbo.ops_SsnRevealLog
    WHERE RevealedAt >= DATEADD(hour, -@HoursBack, SYSDATETIME())
    ORDER BY RevealId;
    INSERT @md(line) VALUES (N''),
        (N'Refused reveal attempts (audit): ' + CAST((SELECT COUNT(*) FROM #ev WHERE action_id = 'EX' AND object_name = 'usp_RevealSSN' AND succeeded = 0) AS nvarchar(6))
         + N' caller(s) without EXECUTE permission. Out-of-clinic requests are refused and logged inside the procedure before any key is opened.'),
        (N'');

    /* ---------------- PHI access by person ---------------- */
    INSERT @md(line) VALUES (N'## PHI access by person'), (N''),
        (N'| Person | Statements | Allowed | Denied | Objects |'), (N'|---|---:|---:|---:|---|');
    INSERT @md(line)
    SELECT N'| ' + who + N' | ' + CAST(COUNT(*) AS nvarchar(8)) + N' | ' + CAST(SUM(CAST(succeeded AS int)) AS nvarchar(8))
           + N' | ' + CAST(SUM(1 - CAST(succeeded AS int)) AS nvarchar(8)) + N' | '
           + (SELECT STRING_AGG(o, ', ') FROM (SELECT DISTINCT schema_name + '.' + object_name AS o FROM #ev e2
                                               WHERE e2.action_id IN ('SL','IN','UP','DL','EX') AND e2.database_name = 'ClinicLab'
                                                 AND ISNULL(NULLIF(e2.session_server_principal_name, ''), e2.server_principal_name) = g.who) d) + N' |'
    FROM (SELECT ISNULL(NULLIF(session_server_principal_name, ''), server_principal_name) AS who, succeeded
          FROM #ev WHERE action_id IN ('SL','IN','UP','DL','EX') AND database_name = 'ClinicLab') g
    WHERE g.who <> 'lab_dba'
    GROUP BY who
    ORDER BY who;
    INSERT @md(line) VALUES (N''), (N'Counted by the login that opened the session, so reads made inside usp_RevealSSN (which runs as its owner) are charged to the person who called it. DBA activity (lab_dba) is reviewed separately.'), (N'');

    /* ---------------- Privileged accounts ---------------- */
    INSERT @md(line) VALUES (N'## Privileged accounts'), (N''), (N'| Scope | Role | Member | Login state |'), (N'|---|---|---|---|');
    INSERT @md(line)
    SELECT N'| Server | ' + r.name + N' | ' + p.name + N' | ' + CASE WHEN p.is_disabled = 1 THEN N'disabled' ELSE N'enabled' END + N' |'
    FROM sys.server_role_members rm
    JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id
    JOIN sys.server_principals p ON p.principal_id = rm.member_principal_id
    WHERE r.name IN ('sysadmin','securityadmin','serveradmin') AND p.name NOT LIKE '##%'
    ORDER BY r.name, p.name;
    INSERT @md(line)
    SELECT N'| ClinicLab | ' + r.name + N' | ' + m.name + N' | ' + ISNULL(CASE WHEN sp.is_disabled = 1 THEN N'disabled' ELSE N'enabled' END, N'no login') + N' |'
    FROM ClinicLab.sys.database_role_members rm
    JOIN ClinicLab.sys.database_principals r ON r.principal_id = rm.role_principal_id
    JOIN ClinicLab.sys.database_principals m ON m.principal_id = rm.member_principal_id
    LEFT JOIN sys.server_principals sp ON sp.sid = m.sid
    WHERE r.name LIKE 'db[_]%' AND m.name <> 'dbo'
    ORDER BY r.name, m.name;
    INSERT @md(line) VALUES (N'');

    /* ---------------- Control scorecard ---------------- */
    INSERT @md(line)
    SELECT N'## Control scorecard (scan "' + MAX(RunLabel) + N'", ' + CONVERT(nvarchar(19), MAX(RunAt), 120) + N'): '
           + CAST(SUM(CASE WHEN Status = 'PASS' THEN 1 ELSE 0 END) AS nvarchar(4)) + N' of ' + CAST(COUNT(*) AS nvarchar(4)) + N' pass'
    FROM dbo.CheckResult WHERE RunId = @run;
    INSERT @md(line) VALUES (N''), (N'| Check | Severity | Result | Control | Detail |'), (N'|---|---|---|---|---|');
    INSERT @md(line)
    SELECT N'| ' + CheckId + N' | ' + Severity + N' | ' + CASE Status WHEN 'PASS' THEN N'PASS' ELSE N'**FAIL**' END + N' | ' + Title + N' | ' + ISNULL(Detail, '') + N' |'
    FROM dbo.CheckResult WHERE RunId = @run ORDER BY CASE Status WHEN 'FAIL' THEN 0 ELSE 1 END, CheckId;

    SELECT line FROM @md ORDER BY n;
END
GO

/*  Sample weekly schedule (SQL Server Agent; Developer, Standard and Enterprise editions).
    Not created by the lab run. Uncomment to install.

USE msdb;
EXEC dbo.sp_add_job         @job_name = N'Weekly security report';
EXEC dbo.sp_add_jobstep     @job_name = N'Weekly security report', @step_name = N'Scan',
                            @database_name = N'SecOps', @command = N'EXEC dbo.usp_RunSecurityChecks ''weekly'';',
                            @on_success_action = 3;   -- go to the next step
EXEC dbo.sp_add_jobstep     @job_name = N'Weekly security report', @step_name = N'Report',
                            @database_name = N'SecOps', @command = N'EXEC dbo.usp_SecurityReport @HoursBack = 168;',
                            @output_file_name = N'/var/opt/mssql/reports/security_report.md';
EXEC dbo.sp_add_schedule    @schedule_name = N'Mondays 7am', @freq_type = 8, @freq_interval = 2,
                            @freq_recurrence_factor = 1, @active_start_time = 070000;
EXEC dbo.sp_attach_schedule @job_name = N'Weekly security report', @schedule_name = N'Mondays 7am';
EXEC dbo.sp_add_jobserver   @job_name = N'Weekly security report';
*/
