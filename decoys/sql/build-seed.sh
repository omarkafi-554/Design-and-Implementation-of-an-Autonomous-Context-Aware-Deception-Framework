#!/bin/sh
set -eu
mkdir -p /opt/seed /tmp/mysql
chown mysql:mysql /opt/seed /tmp/mysql
mariadb-install-db --user=mysql --datadir=/opt/seed --skip-test-db > /dev/null
mariadbd --user=mysql --datadir=/opt/seed --skip-networking --general-log=0 &
i=0
until mariadb-admin ping > /dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -gt 60 ] && { echo "mariadbd did not start" >&2; exit 1; }
    sleep 1
done
mariadb -uroot < /opt/acdf/init.sql
mariadb -uroot -N -e "SELECT CONCAT('seed rows: ', COUNT(*)) FROM customers.customers"
mariadb-admin -uroot shutdown
wait
rm -rf /tmp/mysql /tmp/mysqld.sock /tmp/mysqld.pid
