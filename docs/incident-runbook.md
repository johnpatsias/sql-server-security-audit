# Incident runbook: database security alerts

What to do when `usp_SecurityReport` raises an alert. Each section follows the NIST SP 800-61 order: detect and analyze, contain, eradicate, recover, and lessons learned.

## HIGH: Added to privileged role (example: `backdoor_svc` added to sysadmin)

1. **Confirm.** Check for an approved change ticket. No ticket means an incident.
   ```sql
   SELECT event_time_local, server_principal_name, session_server_principal_name, client_ip, statement
   FROM SecOps.dbo.vAuditEvents WHERE action_id IN ('CR','APRL') ORDER BY event_time;
   ```
2. **Contain.** Kill the account's sessions, remove it from the role and disable it. See `sql/80_respond.sql`.
3. **Preserve.** Copy the `.sqlaudit` files somewhere the DBA account can't write. Don't drop anything until you have reviewed what the account did.
4. **Scope.** Who added it? Treat that account as compromised. Rotate its password and review its last 30 days in the audit trail. Check for other new logins, users, jobs, procedures and linked servers.
5. **Eradicate.** Drop the backdoor login. Remove anything else it created.
6. **Recover.** Run `EXEC SecOps.dbo.usp_RunSecurityChecks 'post-incident'` and confirm 28 of 28.
7. **Report.** If PHI may have been viewed, start the HIPAA breach risk assessment (45 CFR 164.402: four factors) with the privacy officer.

## HIGH: Possible password spray

1. Find the source IP and the accounts it targeted (alert detail, `audit_events.csv`).
2. Check whether any targeted account **succeeded** from that IP afterwards. If one did, treat that account as compromised.
3. Block the source at the firewall, and force password resets on the targeted accounts if any succeeded.
4. If the source is an internal host, investigate it as a possibly compromised machine.

## HIGH: Denied privilege change

1. A normal user trying to grant themselves rights is either a mistake or a probe. Ask the user's manager.
2. Repeated attempts, or attempts at server settings, mean you should disable the login until it's explained.

## MEDIUM: Denied PHI access / SSN reveal refused

1. Compare the attempt with the person's job. A billing user querying patient tables or a registrar requesting an out-of-clinic SSN is a possible insider privacy violation.
2. Escalate to the privacy officer under the minimum-necessary policy.

## MEDIUM: Disabled account sign-in attempt

Something still has the retired credential, such as an old app config, a script or a scheduled task. Find the host by `client_ip` and remove the credential.
