/*
  30_access_model.sql
  Least-privilege access model for ClinicLab:
    * one login per person, password policy on, rights only through roles
    * roles: clinician, billing, registration, compliance_auditor, app_role
    * row-level security: staff see only the clinics they are assigned to
    * dynamic data masking on contact fields, with column-level UNMASK for clinicians
  Run as lab_dba.  sqlcmd variables: StaffPassword, AppPassword
*/
SET NOCOUNT ON;
USE master;
GO
DECLARE @logins TABLE (name sysname);
INSERT @logins VALUES ('dr_lopez'),('dr_chen'),('billing_kim'),('registrar_diaz'),('auditor_ray');
DECLARE @n sysname, @sql nvarchar(400);
DECLARE c CURSOR LOCAL FAST_FORWARD FOR SELECT name FROM @logins;
OPEN c; FETCH NEXT FROM c INTO @n;
WHILE @@FETCH_STATUS = 0
BEGIN
    IF SUSER_ID(@n) IS NULL
    BEGIN
        SET @sql = N'CREATE LOGIN ' + QUOTENAME(@n) + N' WITH PASSWORD = ''$(StaffPassword)'', CHECK_POLICY = ON, DEFAULT_DATABASE = ClinicLab';
        EXEC (@sql);
    END
    FETCH NEXT FROM c INTO @n;
END
CLOSE c; DEALLOCATE c;
IF SUSER_ID('clinic_app') IS NULL
    CREATE LOGIN clinic_app WITH PASSWORD = '$(AppPassword)', CHECK_POLICY = ON, DEFAULT_DATABASE = ClinicLab;
GO

USE ClinicLab;
GO
CREATE SCHEMA sec;
GO
/* ---------- Roles ---------- */
CREATE ROLE clinician;
CREATE ROLE billing;
CREATE ROLE registration;
CREATE ROLE compliance_auditor;
CREATE ROLE app_role;
GO
CREATE USER dr_lopez       FOR LOGIN dr_lopez;
CREATE USER dr_chen        FOR LOGIN dr_chen;
CREATE USER billing_kim    FOR LOGIN billing_kim;
CREATE USER registrar_diaz FOR LOGIN registrar_diaz;
CREATE USER auditor_ray    FOR LOGIN auditor_ray;
CREATE USER clinic_app     FOR LOGIN clinic_app;
ALTER ROLE clinician          ADD MEMBER dr_lopez;
ALTER ROLE clinician          ADD MEMBER dr_chen;
ALTER ROLE billing            ADD MEMBER billing_kim;
ALTER ROLE registration       ADD MEMBER registrar_diaz;
ALTER ROLE compliance_auditor ADD MEMBER auditor_ray;
ALTER ROLE app_role           ADD MEMBER clinic_app;
GO

/* Who works at which clinic (drives row-level security) */
CREATE TABLE ref.StaffClinic (
    UserName sysname NOT NULL,
    ClinicId int     NOT NULL REFERENCES ref.Clinic(ClinicId),
    CONSTRAINT PK_StaffClinic PRIMARY KEY (UserName, ClinicId)
);
INSERT ref.StaffClinic VALUES ('dr_lopez', 1), ('dr_chen', 2),
                              ('registrar_diaz', 1),
                              ('billing_kim', 1), ('billing_kim', 2), ('billing_kim', 3);
GO

/* ---------- Billing works from a view: claim + diagnosis code + patient name, no notes ---------- */
CREATE VIEW billing.vClaimDetail
AS
SELECT c.ClaimId, c.ClinicId, c.Payer, c.BilledAmt, c.Status,
       e.VisitDate, e.DiagnosisCode,
       p.MRN, p.FirstName, p.LastName, p.BirthDate, p.Phone
FROM billing.Claim c
JOIN phi.Encounter e ON e.EncounterId = c.EncounterId
JOIN phi.Patient   p ON p.PatientId   = e.PatientId;
GO

/* ---------- Grants (roles only, never users) ---------- */
GRANT SELECT ON phi.Patient    TO clinician;
GRANT SELECT, INSERT, UPDATE ON phi.Encounter TO clinician;
GRANT SELECT ON ref.Clinic     TO clinician;

GRANT SELECT ON billing.vClaimDetail TO billing;
GRANT SELECT, UPDATE ON billing.Claim TO billing;
DENY  SELECT ON SCHEMA::phi TO billing;

GRANT SELECT ON phi.Patient TO registration;

GRANT VIEW DEFINITION TO compliance_auditor;        -- can review permissions, cannot read PHI
DENY  SELECT ON SCHEMA::phi     TO compliance_auditor;
DENY  SELECT ON SCHEMA::billing TO compliance_auditor;

GRANT SELECT, INSERT, UPDATE ON SCHEMA::phi     TO app_role;
GRANT SELECT, INSERT, UPDATE ON SCHEMA::billing TO app_role;
GO

/* ---------- Row-level security ---------- */
CREATE FUNCTION sec.fn_ClinicFilter (@ClinicId int)
RETURNS TABLE
WITH SCHEMABINDING
AS
RETURN
    SELECT 1 AS allowed
    WHERE IS_MEMBER('db_owner') = 1                                            -- DBAs
       OR EXISTS (SELECT 1 FROM ref.StaffClinic s
                  WHERE s.UserName = USER_NAME() AND s.ClinicId = @ClinicId)  -- assigned staff
       OR (IS_MEMBER('app_role') = 1
           AND CAST(SESSION_CONTEXT(N'ClinicId') AS int) = @ClinicId);        -- app, per request
GO
CREATE SECURITY POLICY sec.ClinicIsolation
    ADD FILTER PREDICATE sec.fn_ClinicFilter(ClinicId) ON phi.Patient,
    ADD FILTER PREDICATE sec.fn_ClinicFilter(ClinicId) ON phi.Encounter,
    ADD BLOCK  PREDICATE sec.fn_ClinicFilter(ClinicId) ON phi.Encounter AFTER INSERT,
    ADD FILTER PREDICATE sec.fn_ClinicFilter(ClinicId) ON billing.Claim
WITH (STATE = ON);
GO

/* ---------- Dynamic data masking ---------- */
ALTER TABLE phi.Patient ALTER COLUMN Phone     ADD MASKED WITH (FUNCTION = 'partial(0,"(XXX) XXX-",4)');
ALTER TABLE phi.Patient ALTER COLUMN Email     ADD MASKED WITH (FUNCTION = 'email()');
ALTER TABLE phi.Patient ALTER COLUMN BirthDate ADD MASKED WITH (FUNCTION = 'default()');
ALTER TABLE phi.Patient ALTER COLUMN Street    ADD MASKED WITH (FUNCTION = 'default()');
GO
/* Clinicians need phone and date of birth; nobody but registration needs the full address */
GRANT UNMASK ON phi.Patient(Phone)     TO clinician;
GRANT UNMASK ON phi.Patient(BirthDate) TO clinician;
GRANT UNMASK ON phi.Patient(Phone)     TO registration;
GRANT UNMASK ON phi.Patient(BirthDate) TO registration;
GRANT UNMASK ON phi.Patient(Street)    TO registration;
GRANT UNMASK ON phi.Patient(Email)     TO registration;
GO
