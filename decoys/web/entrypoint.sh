#!/bin/sh
set -eu
ORG=$(printf '%s' "${DECOY_ORG:-ACME Corp}" | tr -cd 'A-Za-z0-9 ._-' | cut -c1-40)
mkdir -p /tmp/nginx/body /tmp/nginx/proxy /tmp/nginx/fastcgi /tmp/nginx/uwsgi /tmp/nginx/scgi
cp -r /opt/www /tmp/www
find /tmp/www -type f -name '*.html' -exec sed -i "s/__ORG__/$ORG/g" {} +
touch /tmp/access.json
tail -F -n +1 /tmp/access.json 2>/dev/null &
echo "acdf-decoy web ready host=$(hostname) org=$ORG"
exec nginx -e stderr -g 'daemon off;'
