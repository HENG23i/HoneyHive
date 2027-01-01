#!/bin/sh
set -eu

export MYSQL_PWD="$(cat "$MARIADB_ROOT_PASSWORD_FILE")"
counts="$(mariadb --protocol=socket --user=root --batch --skip-column-names --connect-timeout=4 \
  --execute='SELECT COUNT(*) FROM operations.departments;
             SELECT COUNT(*) FROM operations.equipment;
             SELECT COUNT(*) FROM operations.service_tickets;')"
unset MYSQL_PWD

test "$counts" = "$(printf '3\n5\n5')"
