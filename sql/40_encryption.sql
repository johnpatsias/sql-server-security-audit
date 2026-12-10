/*
  40_encryption.sql
  Three layers of encryption:
    1. TDE: the ClinicLab data and log files (and its backups) are encrypted at rest.
    2. Column encryption: SSNs are stored only as AES-256 ciphertext. Only the
       registration role can reveal one, through a procedure that logs every reveal.
    3. Encrypted backups, verified with RESTORE VERIFYONLY and a real test restore.
  Certificates and keys are backed up first, because a TDE database without its
  certificate cannot be restored anywhere.
  Run as lab_dba.  sqlcmd variables: MasterKeyPassword, CertBackupPassword, BackupPath
*/
SET NOCOUNT ON;
USE master;
GO
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = '##MS_DatabaseMasterKey##')
    CREATE MASTER KEY ENCRYPTION BY PASSWORD = '$(MasterKeyPassword)';
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = 'TDE_ClinicLab_Cert')
    CREATE CERTIFICATE TDE_ClinicLab_Cert WITH SUBJECT = 'ClinicLab TDE certificate', EXPIRY_DATE = '2030-12-31';
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = 'Backup_Cert')
    CREATE CERTIFICATE Backup_Cert WITH SUBJECT = 'ClinicLab backup encryption', EXPIRY_DATE = '2030-12-31';
GO
/* Back up both certificates with their private keys before using them */
BACKUP CERTIFICATE TDE_ClinicLab_Cert TO FILE = '$(BackupPath)TDE_ClinicLab_Cert.cer'
    WITH PRIVATE KEY (FILE = '$(BackupPath)TDE_ClinicLab_Cert.pvk', ENCRYPTION BY PASSWORD = '$(CertBackupPassword)');
BACKUP CERTIFICATE Backup_Cert TO FILE = '$(BackupPath)Backup_Cert.cer'
    WITH PRIVATE KEY (FILE = '$(BackupPath)Backup_Cert.pvk', ENCRYPTION BY PASSWORD = '$(CertBackupPassword)');
GO

/* ---------- 1. TDE ---------- */
USE ClinicLab;
GO
IF NOT EXISTS (SELECT 1 FROM sys.dm_database_encryption_keys WHERE database_id = DB_ID())
    CREATE DATABASE ENCRYPTION KEY WITH ALGORITHM = AES_256
        ENCRYPTION BY SERVER CERTIFICATE TDE_ClinicLab_Cert;
GO
ALTER DATABASE ClinicLab SET ENCRYPTION ON;
GO
/* Wait for the background encryption scan to finish (state 3 = encrypted) */
DECLARE @i int = 0;
WHILE (SELECT encryption_state FROM sys.dm_database_encryption_keys WHERE database_id = DB_ID('ClinicLab')) <> 3 AND @i < 120
BEGIN
    WAITFOR DELAY '00:00:01'; SET @i += 1;
END
SELECT DB_NAME(database_id) AS db, encryption_state, key_algorithm, key_length, percent_complete
FROM sys.dm_database_encryption_keys WHERE database_id = DB_ID('ClinicLab');
GO

/* ---------- 2. Column encryption for SSN ---------- */
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = '##MS_DatabaseMasterKey##')
    CREATE MASTER KEY ENCRYPTION BY PASSWORD = '$(MasterKeyPassword)';
CREATE CERTIFICATE SSN_Cert WITH SUBJECT = 'ClinicLab SSN column key protector', EXPIRY_DATE = '2030-12-31';
CREATE SYMMETRIC KEY SSN_Key WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE SSN_Cert;
GO
BACKUP CERTIFICATE SSN_Cert TO FILE = '$(BackupPath)SSN_Cert.cer'
    WITH PRIVATE KEY (FILE = '$(BackupPath)SSN_Cert.pvk', ENCRYPTION BY PASSWORD = '$(CertBackupPassword)');
GO
ALTER TABLE phi.Patient ADD SSN_Enc varbinary(160) NULL, SSN_Last4 char(4) NULL;
GO
OPEN SYMMETRIC KEY SSN_Key DECRYPTION BY CERTIFICATE SSN_Cert;
/* The PatientId is used as an authenticator: ciphertext copied onto another
   patient's row will not decrypt. */
UPDATE phi.Patient
SET SSN_Enc   = ENCRYPTBYKEY(KEY_GUID('SSN_Key'), SSN, 1, CONVERT(varbinary(4), PatientId)),
    SSN_Last4 = RIGHT(SSN, 4);
CLOSE SYMMETRIC KEY SSN_Key;
GO
/* Check every row round-trips before the plaintext column is dropped */
OPEN SYMMETRIC KEY SSN_Key DECRYPTION BY CERTIFICATE SSN_Cert;
DECLARE @bad int = (SELECT COUNT(*) FROM phi.Patient
                    WHERE SSN IS NOT NULL
                      AND ISNULL(CONVERT(char(11), DECRYPTBYKEY(SSN_Enc, 1, CONVERT(varbinary(4), PatientId))), '') <> SSN);
CLOSE SYMMETRIC KEY SSN_Key;
IF @bad > 0
BEGIN
    RAISERROR('%d SSNs did not round-trip; plaintext column kept.', 16, 1, @bad);
    RETURN;
END
ALTER TABLE phi.Patient DROP COLUMN SSN;
PRINT 'SSN plaintext column dropped after a full round-trip check.';
GO

CREATE TABLE ops_SsnRevealLog (
    RevealId   int IDENTITY(1,1) PRIMARY KEY,
    RevealedAt datetime2(0) NOT NULL DEFAULT SYSDATETIME(),
    LoginName  sysname NOT NULL,
    PatientId  int NOT NULL,
    Outcome    varchar(20) NOT NULL,          -- REVEALED / REFUSED_CLINIC
    Reason     varchar(100) NOT NULL
);
GO
/* Runs as the owner so callers never get rights on the key itself.
   Because EXECUTE AS OWNER would bypass row-level security, the clinic
   assignment of the real caller (ORIGINAL_LOGIN) is checked explicitly. */
CREATE PROCEDURE phi.usp_RevealSSN
    @PatientId int,
    @Reason    varchar(100)
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    IF LEN(ISNULL(@Reason, '')) < 5
        THROW 50001, 'A reason is required to reveal an SSN.', 1;
    IF NOT EXISTS (SELECT 1 FROM phi.Patient p
                   JOIN ref.StaffClinic s ON s.ClinicId = p.ClinicId
                   WHERE p.PatientId = @PatientId AND s.UserName = ORIGINAL_LOGIN())
    BEGIN
        INSERT dbo.ops_SsnRevealLog (LoginName, PatientId, Outcome, Reason) VALUES (ORIGINAL_LOGIN(), @PatientId, 'REFUSED_CLINIC', @Reason);
        THROW 50002, 'Caller is not assigned to this patient''s clinic.', 1;
    END

    INSERT dbo.ops_SsnRevealLog (LoginName, PatientId, Outcome, Reason) VALUES (ORIGINAL_LOGIN(), @PatientId, 'REVEALED', @Reason);

    OPEN SYMMETRIC KEY SSN_Key DECRYPTION BY CERTIFICATE SSN_Cert;
    SELECT PatientId, MRN,
           CONVERT(char(11), DECRYPTBYKEY(SSN_Enc, 1, CONVERT(varbinary(4), PatientId))) AS SSN
    FROM phi.Patient WHERE PatientId = @PatientId;
    CLOSE SYMMETRIC KEY SSN_Key;
END
GO
GRANT EXECUTE ON phi.usp_RevealSSN TO registration;
GO

/* ---------- 3. Encrypted backup, verified and test-restored ---------- */
USE master;
GO
BACKUP DATABASE ClinicLab TO DISK = '$(BackupPath)ClinicLab_full.bak'
WITH INIT, FORMAT, COMPRESSION, CHECKSUM,
     ENCRYPTION (ALGORITHM = AES_256, SERVER CERTIFICATE = Backup_Cert);
GO
RESTORE VERIFYONLY FROM DISK = '$(BackupPath)ClinicLab_full.bak' WITH CHECKSUM;
GO
IF DB_ID('ClinicLab_RestoreTest') IS NOT NULL DROP DATABASE ClinicLab_RestoreTest;
RESTORE DATABASE ClinicLab_RestoreTest FROM DISK = '$(BackupPath)ClinicLab_full.bak'
WITH MOVE 'ClinicLab'     TO '$(BackupPath)ClinicLab_RestoreTest.mdf',
     MOVE 'ClinicLab_log' TO '$(BackupPath)ClinicLab_RestoreTest.ldf';
GO
SELECT 'restore test' AS step,
       (SELECT COUNT(*) FROM ClinicLab_RestoreTest.phi.Patient)   AS patients,
       (SELECT COUNT(*) FROM ClinicLab_RestoreTest.phi.Encounter) AS encounters;
DBCC CHECKDB ('ClinicLab_RestoreTest') WITH NO_INFOMSGS;
DROP DATABASE ClinicLab_RestoreTest;
GO
