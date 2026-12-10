/*
  00_setup_lab.sql
  Builds the lab: a fictional three-clinic practice ("ClinicLab") with synthetic
  patients, plus the insecure starting state a real audit often finds.
  Run once as sa on a fresh instance. Every person, SSN and phone number is made up
  (SSNs use the 900-999 area numbers, which the SSA never issues).

  sqlcmd variables: DbaPassword, LegacyAppPassword
*/
SET NOCOUNT ON;
USE master;
GO

/* ---------- Named DBA login so sa can be disabled later ---------- */
IF SUSER_ID('lab_dba') IS NULL
BEGIN
    CREATE LOGIN lab_dba WITH PASSWORD = '$(DbaPassword)', CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;
    ALTER SERVER ROLE sysadmin ADD MEMBER lab_dba;
END
GO

/* ---------- Insecure server settings (the "before" state) ---------- */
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
    BEGIN TRY EXEC sp_configure @o, 1; END TRY
    BEGIN CATCH PRINT @o + ': not supported on this platform, skipped'; END CATCH
    FETCH NEXT FROM oc INTO @o;
END
CLOSE oc; DEALLOCATE oc;
RECONFIGURE;
GO

/* Legacy application login: no password policy, and sysadmin "to make it work" */
IF SUSER_ID('clinic_app_old') IS NULL
BEGIN
    CREATE LOGIN clinic_app_old WITH PASSWORD = '$(LegacyAppPassword)', CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF;
    ALTER SERVER ROLE sysadmin ADD MEMBER clinic_app_old;
END
GO

/* ---------- The clinic database ---------- */
IF DB_ID('ClinicLab') IS NOT NULL
BEGIN
    ALTER DATABASE ClinicLab SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE ClinicLab;
END
GO
CREATE DATABASE ClinicLab;
GO
ALTER DATABASE ClinicLab SET TRUSTWORTHY ON;
ALTER DATABASE ClinicLab SET RECOVERY FULL;
GO
USE ClinicLab;
GO
CREATE SCHEMA ref;
GO
CREATE SCHEMA phi;
GO
CREATE SCHEMA billing;
GO

CREATE TABLE ref.Clinic (
    ClinicId   int          NOT NULL PRIMARY KEY,
    ClinicName varchar(80)  NOT NULL,
    City       varchar(40)  NOT NULL
);

CREATE TABLE phi.Patient (
    PatientId  int IDENTITY(1,1) NOT NULL PRIMARY KEY,
    ClinicId   int          NOT NULL REFERENCES ref.Clinic(ClinicId),
    MRN        char(10)     NOT NULL UNIQUE,
    FirstName  varchar(40)  NOT NULL,
    LastName   varchar(40)  NOT NULL,
    BirthDate  date         NOT NULL,
    SSN        char(11)     NULL,          -- plaintext: fixed in 40_encryption.sql
    Phone      varchar(14)  NULL,
    Email      varchar(80)  NULL,
    Street     varchar(80)  NULL,
    Zip        char(5)      NULL
);

CREATE TABLE phi.Encounter (
    EncounterId   int IDENTITY(1,1) NOT NULL PRIMARY KEY,
    PatientId     int          NOT NULL REFERENCES phi.Patient(PatientId),
    ClinicId      int          NOT NULL REFERENCES ref.Clinic(ClinicId),
    VisitDate     date         NOT NULL,
    DiagnosisCode varchar(8)   NOT NULL,
    ProviderName  varchar(60)  NOT NULL,
    Note          varchar(400) NULL
);

CREATE TABLE billing.Claim (
    ClaimId     int IDENTITY(1,1) NOT NULL PRIMARY KEY,
    EncounterId int           NOT NULL REFERENCES phi.Encounter(EncounterId),
    ClinicId    int           NOT NULL,
    Payer       varchar(40)   NOT NULL,
    BilledAmt   decimal(10,2) NOT NULL,
    Status      varchar(12)   NOT NULL
);
GO

INSERT ref.Clinic VALUES (1, 'Northside Family Medicine', 'Jupiter'),
                         (2, 'Lakeside Pediatrics',       'Lake Worth'),
                         (3, 'Harbor Internal Medicine',  'Boynton Beach');

/* Deterministic synthetic patients (no RAND: same data on every run) */
DECLARE @first TABLE (i int IDENTITY(0,1), n varchar(40));
DECLARE @last  TABLE (i int IDENTITY(0,1), n varchar(40));
INSERT @first(n) VALUES ('Ana'),('Luis'),('Maria'),('James'),('Grace'),('Omar'),('Sofia'),('Daniel'),
                        ('Chloe'),('Mateo'),('Priya'),('Ethan'),('Nadia'),('Samuel'),('Lucia'),('Owen');
INSERT @last(n)  VALUES ('Rivera'),('Nguyen'),('Patel'),('Johnson'),('Garcia'),('Okafor'),('Kim'),
                        ('Silva'),('Brown'),('Haddad'),('Lopez'),('Murphy'),('Chen'),('Torres');

;WITH n AS (SELECT TOP (600) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS k
            FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT phi.Patient (ClinicId, MRN, FirstName, LastName, BirthDate, SSN, Phone, Email, Street, Zip)
SELECT (k % 3) + 1,
       'MRN' + RIGHT('0000000' + CAST(k AS varchar(7)), 7),
       f.n, l.n,
       DATEADD(day, -((k * 137) % 30000) - 365, '2026-01-01'),
       CAST(900 + (k % 99) AS varchar(3)) + '-' + RIGHT('0' + CAST((k * 7) % 100 AS varchar(2)), 2)
           + '-' + RIGHT('000' + CAST((k * 31) % 10000 AS varchar(4)), 4),
       '(561) 555-' + RIGHT('000' + CAST(k % 10000 AS varchar(4)), 4),
       LOWER(f.n) + '.' + LOWER(l.n) + CAST(k AS varchar(4)) + '@example.com',
       CAST(100 + k AS varchar(5)) + ' Palm Way',
       CASE k % 3 WHEN 0 THEN '33458' WHEN 1 THEN '33460' ELSE '33435' END
FROM n
JOIN @first f ON f.i = k % 16
JOIN @last  l ON l.i = (k / 16) % 14;

;WITH n AS (SELECT TOP (3) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS v FROM sys.all_objects)
INSERT phi.Encounter (PatientId, ClinicId, VisitDate, DiagnosisCode, ProviderName, Note)
SELECT p.PatientId, p.ClinicId,
       DATEADD(day, -((p.PatientId * 11 + n.v * 41) % 700), '2026-11-30'),
       CHOOSE(((p.PatientId + n.v) % 6) + 1, 'E11.9', 'I10', 'J06.9', 'Z00.00', 'F41.1', 'M54.5'),
       CHOOSE(p.ClinicId, 'Dr. Lopez', 'Dr. Chen', 'Dr. Okafor'),
       'Synthetic visit note ' + CAST(n.v AS varchar(2))
FROM phi.Patient p CROSS JOIN n;

INSERT billing.Claim (EncounterId, ClinicId, Payer, BilledAmt, Status)
SELECT e.EncounterId, e.ClinicId,
       CHOOSE((e.EncounterId % 4) + 1, 'Medicare', 'Medicaid', 'Commercial A', 'Commercial B'),
       CAST(85 + (e.EncounterId * 13) % 400 AS decimal(10,2)),
       CHOOSE((e.EncounterId % 3) + 1, 'Paid', 'Pending', 'Denied')
FROM phi.Encounter e;
GO

/* ---------- Insecure database permissions (the "before" state) ---------- */
GRANT CONNECT TO guest;
GRANT SELECT ON SCHEMA::phi TO public;           -- everyone can read PHI
CREATE USER frontdesk WITHOUT LOGIN;
ALTER ROLE db_owner ADD MEMBER frontdesk;        -- shared front-desk account as db_owner
GO
