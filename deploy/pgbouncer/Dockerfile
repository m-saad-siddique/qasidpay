# PgBouncer 1.25 (Alpine 3.23 package) + curl/jq for the vault login. ~15 MB.
FROM alpine:3.23
# apk upgrade: take the Alpine security fixes released after the base image (W8 SBOM scan: busybox, libssl3)
RUN apk upgrade --no-cache && apk add --no-cache pgbouncer curl jq && \
    adduser -D -H -u 70 -s /sbin/nologin pgbouncer && \
    rm -rf /etc/pgbouncer/*
COPY pgbouncer.ini /etc/pgbouncer/pgbouncer.ini
COPY entrypoint.sh /usr/local/bin/pgbouncer-entrypoint
USER pgbouncer
EXPOSE 6432
ENTRYPOINT ["/usr/local/bin/pgbouncer-entrypoint"]
