FROM mariadb:11.4

RUN groupadd --gid 23306 honeyhive_audit \
    && install -d -o mysql -g honeyhive_audit -m 2750 /var/log/honeyhive \
    && test -f /usr/lib/mysql/plugin/server_audit.so

ENV TZ=UTC UMASK=0660

COPY honeyhive.cnf /etc/mysql/mariadb.conf.d/99-honeyhive.cnf
COPY seed.sql /docker-entrypoint-initdb.d/10-honeyhive.sql
COPY verify-seed.sh /usr/local/bin/verify-honeyhive-seed
RUN chmod 0755 /usr/local/bin/verify-honeyhive-seed
