# IT Helpdesk
This document outlines the structure, deployment, and maintenance procedures for the ACME Corp. IT Helpdesk web application. This application serves as the central platform for employees to submit, track, and resolve IT support requests efficiently.

## Deployment
1. Ensure the application files are deployed on the server app02.
2. Verify connectivity between app02 and the database server db01.internal.
3. The application connects to the MariaDB database named helpdesk on db01.internal.
4. Database access is managed via the service account app_rw.
5. All user and ticket data resides in the users and tickets tables within the helpdesk database.

## Maintenance
* Perform daily database backups of the helpdesk database on db01.internal.
* Rotate log files located in the /logs directory on app02 weekly.
* System alerts and critical error notifications are sent via mail.internal.

## Changelog
- 2026-01-15: Initial deployment of the Helpdesk v1.0.
- 2026-03-22: Implemented user role management updates.
- 2026-06-10: Performance tuning for ticket submission module.
- 2026-10-01: Security patch applied for database connectivity.
