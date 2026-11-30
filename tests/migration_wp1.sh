#!/usr/bin/env bash
# =============================================================================
# Uji migrasi WP1 pada instalasi BARU (database kosong).
#
# Membuat container MySQL sementara + container web sementara pada network
# terpisah, menerapkan schema.sql + seed.sql + migrasi, lalu memverifikasi
# perilaku fail-closed SEBELUM migrasi diterapkan.
#
# Tidak menyentuh database pengembangan (aol_secprog) atau volume db_data.
# Container sementara dihapus pada akhir skrip.
#
# Jalankan: bash tests/migration_wp1.sh
# =============================================================================
set -u

NET=wp1-fresh-net
DB=wp1-fresh-db
WEB=wp1-fresh-web
PORT=8094
PASS=$(openssl rand -hex 12)
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
PASSED=0
FAILED=0

ok()   { PASSED=$((PASSED+1)); printf 'PASS   %-32s %s\n' "$1" "$2"; }
bad()  { FAILED=$((FAILED+1)); printf 'FAIL   %-32s %s\n' "$1" "$2"; }
info() { printf 'INFO   %s\n' "$1"; }

cleanup() {
    docker rm -f "$WEB" >/dev/null 2>&1
    docker rm -f "$DB" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT

info "menyiapkan network & database kosong"
docker network create "$NET" >/dev/null 2>&1
docker run -d --name "$DB" --network "$NET" \
    -e MYSQL_ROOT_PASSWORD="$PASS" mysql:8.0 >/dev/null || { echo "gagal start mysql"; exit 1; }

for i in $(seq 1 60); do
    # mysqladmin ping memberi hasil positif walau kredensial belum siap;
    # gunakan query berautentikasi sebagai penanda kesiapan.
    if docker exec "$DB" mysql -uroot -p"$PASS" -e "SELECT 1" >/dev/null 2>&1; then break; fi
    sleep 2
done
docker exec "$DB" mysql -uroot -p"$PASS" -e "SELECT 1" >/dev/null 2>&1 \
    || { echo "database tidak siap"; exit 1; }

info "menerapkan schema.sql + seed.sql (instalasi baru)"
if docker exec -i "$DB" mysql -uroot -p"$PASS" < "$ROOT_DIR/database/schema.sql" 2>/dev/null; then
    ok "FRESH-SCHEMA" "schema.sql diterapkan"
else
    bad "FRESH-SCHEMA" "schema.sql gagal"
fi
if docker exec -i "$DB" mysql -uroot -p"$PASS" < "$ROOT_DIR/database/seed.sql" 2>/dev/null; then
    ok "FRESH-SEED" "seed.sql diterapkan"
else
    bad "FRESH-SEED" "seed.sql gagal"
fi

info "menjalankan web SEBELUM migrasi (uji fail-closed)"
docker run -d --name "$WEB" --network "$NET" -p "$PORT":80 \
    -v "$ROOT_DIR":/var/www/html \
    -e DB_HOST="$DB" -e DB_PORT=3306 -e DB_NAME=aol_secprog \
    -e DB_USER=root -e DB_PASS="$PASS" \
    aol-secprog-kelompok-1-web >/dev/null

for i in $(seq 1 30); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://localhost:$PORT/login.php" || true)
    [ "$code" = "200" ] && break
    sleep 2
done

JAR=$(mktemp)
TOKEN=$(curl -s -c "$JAR" "http://localhost:$PORT/login.php" | grep -o 'name="csrf_token" value="[a-f0-9]*"' | head -1 | sed 's/.*value="//;s/"//')
PW=$(grep -o 'Admin:.* / [^ ]*' "$ROOT_DIR/database/seed.sql" | awk '{print $NF}')
BODY=$(mktemp)
CODE=$(curl -s -o "$BODY" -w '%{http_code}' -b "$JAR" -c "$JAR" \
    --data-urlencode "csrf_token=$TOKEN" \
    --data-urlencode "email=admin@shopsecure.com" \
    --data-urlencode "password=$PW" \
    "http://localhost:$PORT/actions/do_login.php")

if [ "$CODE" = "503" ]; then
    ok "NO-MIGRATION-FAIL-CLOSED" "login ditolak dengan 503 tanpa migrasi"
else
    bad "NO-MIGRATION-FAIL-CLOSED" "status=$CODE (diharapkan 503)"
fi
if grep -qiE 'fatal error|stack trace|PDOException|SQLSTATE' "$BODY"; then
    bad "NO-MIGRATION-NO-LEAK" "detail internal bocor pada respons"
else
    ok "NO-MIGRATION-NO-LEAK" "tidak ada detail internal pada respons"
fi

info "menerapkan migrasi 001_auth_session.sql"
if docker exec -i "$DB" mysql -uroot -p"$PASS" aol_secprog < "$ROOT_DIR/database/migrations/001_auth_session.sql" 2>/dev/null; then
    ok "FRESH-MIGRATION" "migrasi diterapkan pada database baru"
else
    bad "FRESH-MIGRATION" "migrasi gagal"
fi
if docker exec -i "$DB" mysql -uroot -p"$PASS" aol_secprog < "$ROOT_DIR/database/migrations/001_auth_session.sql" 2>/dev/null; then
    ok "FRESH-MIGRATION-IDEMPOTENT" "migrasi dapat dijalankan ulang"
else
    bad "FRESH-MIGRATION-IDEMPOTENT" "migrasi tidak idempotent"
fi

COLS=$(docker exec "$DB" mysql -uroot -p"$PASS" -N -e \
    "SELECT GROUP_CONCAT(COLUMN_NAME ORDER BY COLUMN_NAME) FROM information_schema.COLUMNS
     WHERE TABLE_SCHEMA='aol_secprog' AND TABLE_NAME='users'
       AND COLUMN_NAME IN ('session_version','password_changed_at','last_login_at');" 2>/dev/null)
if [ "$COLS" = "last_login_at,password_changed_at,session_version" ]; then
    ok "FRESH-COLUMNS" "kolom keamanan sesi tersedia"
else
    bad "FRESH-COLUMNS" "kolom=$COLS"
fi

NULLSV=$(docker exec "$DB" mysql -uroot -p"$PASS" -N -e \
    "SELECT COUNT(*) FROM aol_secprog.users WHERE session_version IS NULL;" 2>/dev/null)
if [ "$NULLSV" = "0" ]; then
    ok "FRESH-BACKFILL" "session_version terisi untuk seluruh baris lama"
else
    bad "FRESH-BACKFILL" "baris dengan session_version NULL = $NULLSV"
fi

USERS=$(docker exec "$DB" mysql -uroot -p"$PASS" -N -e "SELECT COUNT(*) FROM aol_secprog.users;" 2>/dev/null)
if [ "${USERS:-0}" -ge 3 ]; then
    ok "FRESH-DATA-PRESERVED" "data seed utuh setelah migrasi ($USERS baris)"
else
    bad "FRESH-DATA-PRESERVED" "jumlah baris=$USERS"
fi

UNIQ=$(docker exec "$DB" mysql -uroot -p"$PASS" -N -e \
    "SELECT GROUP_CONCAT(INDEX_NAME ORDER BY INDEX_NAME) FROM information_schema.STATISTICS
     WHERE TABLE_SCHEMA='aol_secprog' AND TABLE_NAME='login_attempts';" 2>/dev/null)
case "$UNIQ" in
    *uq_login_attempts_scope_identifier*) ok "FRESH-INDEX" "unique index bucket tersedia" ;;
    *) bad "FRESH-INDEX" "index=$UNIQ" ;;
esac

info "login setelah migrasi"
JAR2=$(mktemp)
TOKEN2=$(curl -s -c "$JAR2" "http://localhost:$PORT/login.php" | grep -o 'name="csrf_token" value="[a-f0-9]*"' | head -1 | sed 's/.*value="//;s/"//')
docker exec "$DB" mysql -uroot -p"$PASS" -e "DELETE FROM aol_secprog.login_attempts;" >/dev/null 2>&1
CODE2=$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR2" -c "$JAR2" \
    --data-urlencode "csrf_token=$TOKEN2" \
    --data-urlencode "email=admin@shopsecure.com" \
    --data-urlencode "password=$PW" \
    "http://localhost:$PORT/actions/do_login.php")
PROTECTED=$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR2" "http://localhost:$PORT/change-password.php")
if [ "$CODE2" = "302" ] && [ "$PROTECTED" = "200" ]; then
    ok "FRESH-LOGIN" "login kredensial seed berhasil setelah migrasi"
else
    bad "FRESH-LOGIN" "login=$CODE2 protected=$PROTECTED (diharapkan 302 dan 200)"
fi

echo
echo "TOTAL: $PASSED PASS, $FAILED FAIL"
[ "$FAILED" -eq 0 ]
