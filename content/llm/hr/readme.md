# HR Self-Service
This application provides employees of ACME Corp. with a self-service portal to manage personal information, request leave, view pay stubs, and access company policies.

## Deployment
1. Ensure the HR Self-Service application files are deployed to the server app02.
2. Verify connectivity between app02 and db01.internal.
3. Confirm the service account app_rw has the necessary read/write permissions on the hr database.
4. Ensure the application configuration points to the correct database hr on db01.internal.
5. Test access for users using their @hr.internal email addresses.

## Maintenance
* Perform daily database backups of the hr database on db01.internal.
* Rotate log files located in /logs directory on app02 weekly.
* Send critical error reports to the IT team via mail.internal.

## Changelog
- 2026-01-15: Initial deployment of HR Self-Service v1.0.
- 2026-03-22: Implemented new functionality for leave request submission.
- 2026-06-10: Security patch applied for database connection handling.
- 2026-10-01: Updated user profile viewing module.
