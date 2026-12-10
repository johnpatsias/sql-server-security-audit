/*
  20_harden.sql
  Server and database hardening. Each block fixes one finding from the baseline scan.
  Run as lab_dba (not sa: sa is disabled at the end of this script).
*/
SET NOCOUNT ON;
USE master;
GO

/* C01-C08: turn off the risky features nobody here uses */
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
DECLARE @opt TABLE (name nvarchar(70));
INSERT @opt VALUES ('xp_cmdshell'),('clr enabled'),('Ole Automation Procedures'),('Ad Hoc Distributed Queries'),
                   ('cross db ownership chaining'),('remote admin connections'),('scan for startup procs'),
                   ('contained database authentication');
DECLARE @o nvarchar(70);
DECLARE oc CURSOR LOCAL FAST_FORWARD FOR SELECT name FROM @opt;
OPEN oc; FETCH NEXT FROM oc INTO @o;
WHILE @@FETCH_STATUS = 0
BEGIN
    /* xp_cmdshell and OLE Automation do not exist on SQL Server on Linux */
    BEGIN TRY EXEC sp_configure @o, 0; END TRY
    BEGIN CATCH PRINT @o + ': not supported on this platform, skipped'; END CATCH
    FETCH NEXT FROM oc INTO @o;
END
CLOSE oc; DEALLOCATE oc;
RECONFIGURE;
EXEC sp_configure 'show advanced options', 0; RECONFIGURE;
GO

/* C11 + C13: the legacy app login loses sysadmin and is disabled.
   Its replacement (clinic_app) is created with least privilege in 30_access_model.sql. */
IF IS_SRVROLEMEMBER('sysadmin', 'clinic_app_old') = 1
    ALTER SERVER ROLE sysadmin DROP MEMBER clinic_app_old;
ALTER LOGIN clinic_app_old DISABLE;
GO

/* C13: Windows BUILTIN\Administrators should not be sysadmin (CIS 3.11) */
IF SUSER_ID('BUILTIN\Administrators') IS NOT NULL
   AND IS_SRVROLEMEMBER('sysadmin', 'BUILTIN\Administrators') = 1
    ALTER SERVER ROLE sysadmin DROP MEMBER [BUILTIN\Administrators];
GO

/* C12: the named DBA account follows the password expiration policy */
ALTER LOGIN lab_dba WITH CHECK_EXPIRATION = ON;
GO

/* C16: TRUSTWORTHY off */
ALTER DATABASE ClinicLab SET TRUSTWORTHY OFF;
GO

USE ClinicLab;
GO
/* C15: guest cannot connect */
REVOKE CONNECT FROM guest;
/* C17: public no longer reads PHI */
REVOKE SELECT ON SCHEMA::phi FROM public;
/* C18: the shared front-desk account leaves db_owner and is removed */
ALTER ROLE db_owner DROP MEMBER frontdesk;
DROP USER frontdesk;
GO

/* C09 + C10: rename and disable sa last, after lab_dba is confirmed as sysadmin */
USE master;
GO
IF IS_SRVROLEMEMBER('sysadmin', 'lab_dba') = 1
BEGIN
    DECLARE @sa sysname = (SELECT name FROM sys.server_principals WHERE principal_id = 1);
    IF @sa = 'sa' EXEC ('ALTER LOGIN [sa] WITH NAME = [lab_sa_disabled]');
    ALTER LOGIN [lab_sa_disabled] DISABLE;
END
ELSE
    RAISERROR('lab_dba is not sysadmin; sa was left enabled.', 16, 1);
GO
