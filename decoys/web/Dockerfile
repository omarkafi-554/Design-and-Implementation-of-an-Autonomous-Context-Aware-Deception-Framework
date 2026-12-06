ARG BASE=alpine@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8
FROM ${BASE}

RUN apk add --no-cache nginx \
 && mkdir -p /opt/acdf \
 && apk info -v | sort > /opt/acdf/packages.txt \
 && rm -rf /etc/nginx/http.d

COPY nginx.conf /etc/nginx/nginx.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY www/ /opt/www/
RUN chmod 0644 /etc/nginx/nginx.conf && chmod 0755 /usr/local/bin/entrypoint.sh \
 && chmod -R a+rX /opt/www

LABEL acdf.decoy="web" acdf.version="0.1"
USER nginx
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
