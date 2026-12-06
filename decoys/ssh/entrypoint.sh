#!/bin/sh
set -eu

for d in etc root; do
    if touch "/$d/.rwtest" 2>/dev/null; then
        rm -f "/$d/.rwtest"
        tar --numeric-owner -xpf /var/lib/provision/etc.tar -C / "$d"
    fi
done

mkdir -p /run/sshd
if [ ! -s /etc/ssh/ssh_host_ed25519_key ]; then
    ssh-keygen -q -A
fi

touch /run/utmp && chgrp utmp /run/utmp && chmod 0664 /run/utmp

if touch /var/spool/cron/.rwtest 2>/dev/null; then
    rm -f /var/spool/cron/.rwtest
    install -d -o root -g crontab -m 1733 /var/spool/cron/crontabs
fi

for u in admin deploy $(cat /var/lib/provision/accounts 2>/dev/null); do
    mkdir -p "/home/$u"
    cp -a /etc/skel/. "/home/$u/"
    if [ -d "/var/lib/provision/skel/$u" ]; then cp -a "/var/lib/provision/skel/$u/." "/home/$u/"; fi
    chmod -R go-rwx "/home/$u"
    chown -R "$u:$u" "/home/$u"
done

busybox syslogd -n -O /dev/stdout &

echo "sshd starting host=$(hostname)"
exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
