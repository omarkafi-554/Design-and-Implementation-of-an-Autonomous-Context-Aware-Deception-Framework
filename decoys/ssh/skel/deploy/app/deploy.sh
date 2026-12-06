#!/bin/sh
# deploy.sh <env> - pulls the release and restarts the service
set -e
ENV=${1:-staging}
echo "deploying to $ENV ..."
git -C ~/app pull --ff-only
sudo systemctl restart portal
