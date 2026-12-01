

apply_grants() {
    if [ -z "${MYSQL_DATABASE:-}" ] || [ -z "${MYSQL_USER:-}" ] || [ -z "${MYSQL_ROOT_PASSWORD:-}" ]; then
        echo "[db-hardening] missing MYSQL_DATABASE/MYSQL_USER/MYSQL_ROOT_PASSWORD; skipping grants" >&2
        return 0
    fi

    if [ "$MYSQL_USER" = "root" ]; then
        echo "[db-hardening] refusing to alter root grants" >&2
        return 0
    fi

    if ! [[ "$MYSQL_DATABASE" =~ ^[A-Za-z0-9_]+$ ]] || ! [[ "$MYSQL_USER" =~ ^[A-Za-z0-9_]+$ ]]; then
        echo "[db-hardening] invalid database/user identifier" >&2
        return 1
    fi

    echo "[db-hardening] reducing '$MYSQL_USER' to SELECT/INSERT/UPDATE/DELETE on '$MYSQL_DATABASE'"
    if ! mysql --protocol=socket -uroot -p"$MYSQL_ROOT_PASSWORD" \
        -e "REVOKE ALL PRIVILEGES, GRANT OPTION FROM '$MYSQL_USER'@'%'; GRANT SELECT, INSERT, UPDATE, DELETE ON \`$MYSQL_DATABASE\`.* TO '$MYSQL_USER'@'%'; FLUSH PRIVILEGES;"; then
        echo "[db-hardening] grant update failed; app user may still have Docker defaults" >&2
        return 1
    fi

    echo "[db-hardening] grants applied"
    return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    apply_grants
    exit $?
fi

apply_grants
return $?
