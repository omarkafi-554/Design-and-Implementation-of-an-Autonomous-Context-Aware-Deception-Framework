#!/bin/sh
set -eu
cp -a /opt/seed /tmp/mysql
touch /tmp/mysql/general.log
tail -F -n +1 /tmp/mysql/general.log 2>/dev/null &
echo "acdf-decoy sql ready host=$(hostname)"
exec mariadbd --datadir=/tmp/mysql
