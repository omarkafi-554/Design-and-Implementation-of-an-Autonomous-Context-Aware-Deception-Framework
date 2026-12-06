# Sales CRM
This document provides essential information for the Sales CRM web application used by ACME Corp. It serves as the central platform for managing customer leads, tracking sales deals, and monitoring the sales pipeline across the company.

## Deployment
1. Ensure the application code is deployed onto the server app02.
2. Verify that the application has connectivity to the MariaDB database crm on db01.internal.
3. Confirm that the service account app_rw has the necessary permissions for read/write access to the crm database tables (leads, deals).
4. Configure the application to use the specified service credentials for database connection.
5. Validate that the application can successfully connect to mail.internal for notification services.

## Maintenance
* Perform database backups of the crm database nightly.
* Rotate log files located in the /logs directory weekly.
* System alerts and critical error notifications are routed via mail.internal.
* Review application logs daily for performance anomalies.

## Changelog
- 2026-01-15: Initial deployment of Sales CRM v1.0.
- 2026-03-22: Implemented new lead scoring module.
- 2026-05-10: Database schema update for deal tracking efficiency.
- 2026-08-30: Security patch applied for improved data encryption.
