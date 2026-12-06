# Inventory Management
This application is the central system for tracking all product inventory, managing stock levels, processing incoming and outgoing stock movements, and providing real-time visibility into ACME Corp.'s stock across all locations.

## Deployment
1. Ensure the application files are deployed to the server app02.
2. Verify connectivity between app02 and db01.internal.
3. Configure the application to connect to the MariaDB database inventory on db01.internal using the service account app_rw.
4. Confirm that the application can successfully read and write to the products and stock_moves tables.
5. Test functionality by logging in with credentials ending in @inventory.internal.

## Maintenance
* Perform daily database backups of the inventory database on db01.internal.
* Rotate log files located in /logs directory weekly.
* Critical system alerts will be sent via email to mail.internal.
* Review application logs for any errors occurring on app02.

## Changelog
- 2026-01-15: Initial deployment of Inventory Management v1.0.
- 2026-03-22: Implemented improved stock move logging functionality.
- 2026-06-10: Performance optimization applied to product search queries.
- 2026-10-30: Security patch applied to database connection handling.
