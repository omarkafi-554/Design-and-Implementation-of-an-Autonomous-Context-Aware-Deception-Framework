ARG BASE=ubuntu:22.04
FROM ${BASE}

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        openssh-server busybox-syslogd procps iproute2 iputils-ping less vim-tiny \
        curl wget ca-certificates cron \
 && install -d -o root -g root -m 0700 /var/lib/provision \
 && apt-cache policy sudo | awk '/Candidate:/ {print $2}' | sed 's/-.*//' > /var/lib/provision/sudo_version \
 && test -s /var/lib/provision/sudo_version \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg-query -W -f '${Package}=${Version}\n' | sort > /var/lib/provision/packages.txt \
 && (run-parts --lsbsysinit /etc/update-motd.d > /var/lib/provision/motd.build 2> /dev/null || true) \
 && rm -f /etc/ssh/ssh_host_* /etc/update-motd.d/* /etc/legal /etc/motd \
 && sed -i '/^HISTCONTROL=/d' /etc/skel/.bashrc \
 && touch -r /etc/skel/.profile /etc/skel/.bashrc

RUN useradd -m -s /bin/bash -c "System Administrator" admin \
 && useradd -m -s /bin/bash -c "Deploy User" deploy \
 && echo 'admin:admin123' | chpasswd \
 && echo 'deploy:deploy2024' | chpasswd \
 && usermod -p '*' root

COPY sshd_config /etc/ssh/sshd_config
COPY acdf-session /usr/local/sbin/session-audit
COPY acdf-login /usr/local/sbin/provision-user
COPY acdf-sudo /usr/bin/sudo
COPY acdf-profile.sh /etc/profile.d/zz-audit.sh
COPY entrypoint.sh /usr/local/sbin/entrypoint.sh
COPY skel/ /var/lib/provision/skel/
RUN for f in /etc/ssh/sshd_config /etc/profile.d/zz-audit.sh /usr/local/sbin/session-audit \
             /usr/local/sbin/provision-user /usr/bin/sudo /usr/local/sbin/entrypoint.sh; do \
        sed -i -E '/^[[:space:]]*#([^!]|$)/d' "$f"; \
    done \
 && sed -i "s/@SUDO_VERSION@/$(cat /var/lib/provision/sudo_version)/" /usr/bin/sudo \
 && ! grep -rIl -i -E 'acdf|cowrie|decoy|honeypot' /etc/ssh/sshd_config /etc/profile.d /etc/skel /usr/local /usr/bin/sudo /var/lib/provision/skel \
 && chmod 0755 /usr/local/sbin/session-audit /usr/local/sbin/provision-user /usr/local/sbin/entrypoint.sh \
 && chmod 4755 /usr/bin/sudo \
 && chmod 0644 /etc/ssh/sshd_config /etc/profile.d/zz-audit.sh \
 && tar --numeric-owner -cpf /var/lib/provision/etc.tar -C / \
        --exclude=etc/hostname --exclude=etc/hosts --exclude=etc/resolv.conf etc root

LABEL acdf.decoy="ssh" acdf.version="0.5"
EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
