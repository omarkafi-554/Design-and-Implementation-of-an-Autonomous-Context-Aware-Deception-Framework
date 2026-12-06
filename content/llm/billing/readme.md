# Billing Portal
This document provides essential information for the ACME Corp. Billing Portal web application. This application is used for managing customer billing records, processing payments, and generating invoices for all company services.

## Deployment
1. Ensure the application files are correctly deployed on the server app02.
2. Verify connectivity to the MariaDB database billing on db01.internal.
3. Configure the application to use the service account app_rw for database access.
4. Confirm that the application can connect to the billing database via db01.internal.
5. Ensure all necessary environment variables are set for successful startup on app02.

## Maintenance
* Perform database backups of the billing database nightly.
* Rotate log files located in /logs directory weekly.
* Send critical alerts via email to @billing.internal.
* Review application logs for errors daily.

## Changelog
- 2026-01-15: Initial deployment of the Billing Portal.
- 2026-03-22: Implemented enhanced payment processing module.
- 2026-06-10: Security update applied to user authentication.
- 2026-10-28: Database schema update for new account types.
