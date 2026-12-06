ARG BASE=alpine@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8
FROM ${BASE}

RUN apk add --no-cache mariadb mariadb-client \
 && mkdir -p /opt/acdf \
 && apk info -v | sort > /opt/acdf/packages.txt \
 && rm -f /etc/my.cnf.d/mariadb-server.cnf

COPY zz-acdf.cnf /etc/my.cnf.d/zz-acdf.cnf
COPY init.sql build-seed.sh /opt/acdf/
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0644 /etc/my.cnf.d/zz-acdf.cnf /opt/acdf/init.sql \
 && chmod 0755 /opt/acdf/build-seed.sh /usr/local/bin/entrypoint.sh \
 && /opt/acdf/build-seed.sh

LABEL acdf.decoy="sql" acdf.version="0.1"
USER mysql
EXPOSE 3306
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
