#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PG_BASE="$REPO_ROOT/.pg18"
PG_DEBS="$PG_BASE/debs"
PG_ROOT="$PG_BASE/root"
PG_DATA="$PG_BASE/data"
PG_SOCK="$PG_BASE/run"
PG_LOG="$PG_BASE/postgres.log"

PG_BIN="$PG_ROOT/usr/lib/postgresql/18/bin"
PG_SHARE="$PG_ROOT/usr/share/postgresql/18"
PG_LIB="$PG_ROOT/usr/lib/postgresql/18/lib"

export LD_LIBRARY_PATH="$PG_ROOT/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"

load_database_url() {
  if [[ -z "${DATABASE_URL:-}" && -f "$REPO_ROOT/.env" ]]; then
    local env_line
    env_line="$(grep -E '^DATABASE_URL=' "$REPO_ROOT/.env" | tail -n 1 || true)"
    if [[ -n "$env_line" ]]; then
      DATABASE_URL="${env_line#DATABASE_URL=}"
      DATABASE_URL="${DATABASE_URL%\"}"
      DATABASE_URL="${DATABASE_URL#\"}"
      DATABASE_URL="${DATABASE_URL%\'}"
      DATABASE_URL="${DATABASE_URL#\'}"
    fi
  fi
  DATABASE_URL="${DATABASE_URL:-postgresql+psycopg://agentguard:agentguard@127.0.0.1:5432/agentguard}"

  eval "$(python3 - "$DATABASE_URL" <<'PY'
import shlex
import sys
from urllib.parse import unquote, urlsplit

raw = sys.argv[1]
if "://" in raw:
    scheme, rest = raw.split("://", 1)
    if "+" in scheme:
        scheme = scheme.split("+", 1)[0]
    raw = f"{scheme}://{rest}"

parts = urlsplit(raw)
user = unquote(parts.username or "agentguard")
password = unquote(parts.password or "agentguard")
host = parts.hostname or "127.0.0.1"
port = str(parts.port or 5432)
db = unquote((parts.path or "/agentguard").lstrip("/") or "agentguard")

print(f"PG_USER={shlex.quote(user)}")
print(f"PG_PASSWORD={shlex.quote(password)}")
print(f"PG_HOST={shlex.quote(host)}")
print(f"PG_PORT={shlex.quote(port)}")
print(f"PG_DB={shlex.quote(db)}")
PY
)"
}

install_bins() {
  if [[ -x "$PG_BIN/postgres" && -x "$PG_BIN/initdb" && -x "$PG_BIN/pg_ctl" && -x "$PG_BIN/psql" ]]; then
    return 0
  fi

  echo "[pg_local] Extracting PostgreSQL 18 packages into $PG_ROOT..."
  mkdir -p "$PG_DEBS" "$PG_ROOT"
  (
    cd "$PG_DEBS"
    apt-get download postgresql-18 postgresql-client-18 libpq5
  )
  for deb in "$PG_DEBS"/*.deb; do
    dpkg-deb -x "$deb" "$PG_ROOT"
  done
}

init_cluster() {
  if [[ -f "$PG_DATA/PG_VERSION" ]]; then
    return 0
  fi

  echo "[pg_local] Initializing PostgreSQL 18 cluster in $PG_DATA..."
  mkdir -p "$PG_DATA" "$PG_SOCK"
  chmod 700 "$PG_DATA" "$PG_SOCK"

  "$PG_BIN/initdb" \
    -D "$PG_DATA" \
    -L "$PG_SHARE" \
    --username=postgres \
    --auth-local=trust \
    --auth-host=scram-sha-256 \
    --encoding=UTF8 \
    --locale=C.UTF-8

  cat >> "$PG_DATA/postgresql.conf" <<EOF

# AgentGuard zero-root local configuration
listen_addresses = '127.0.0.1'
port = ${PG_PORT}
unix_socket_directories = '${PG_SOCK}'
dynamic_library_path = '${PG_LIB}'
logging_collector = off
EOF
}

ensure_role_and_db() {
  local sql_user="${PG_USER//\'/\'\'}"
  local sql_pass="${PG_PASSWORD//\'/\'\'}"
  local sql_db="${PG_DB//\'/\'\'}"
  local ident_user="\"${PG_USER//\"/\"\"}\""
  local ident_db="\"${PG_DB//\"/\"\"}\""

  "$PG_BIN/psql" -h "$PG_SOCK" -p "$PG_PORT" -U postgres -d postgres -v ON_ERROR_STOP=1 <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${sql_user}') THEN
    CREATE ROLE ${ident_user} WITH LOGIN PASSWORD '${sql_pass}';
  ELSE
    ALTER ROLE ${ident_user} WITH LOGIN PASSWORD '${sql_pass}';
  END IF;
END
\$\$;
SQL

  local db_exists
  db_exists="$("$PG_BIN/psql" -h "$PG_SOCK" -p "$PG_PORT" -U postgres -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = '${sql_db}'")"
  if [[ "$db_exists" != "1" ]]; then
    "$PG_BIN/psql" -h "$PG_SOCK" -p "$PG_PORT" -U postgres -d postgres -v ON_ERROR_STOP=1 \
      -c "CREATE DATABASE ${ident_db} OWNER ${ident_user};"
  fi

  "$PG_BIN/psql" -h "$PG_SOCK" -p "$PG_PORT" -U postgres -d "$PG_DB" -v ON_ERROR_STOP=1 <<SQL
GRANT ALL PRIVILEGES ON DATABASE ${ident_db} TO ${ident_user};
GRANT ALL ON SCHEMA public TO ${ident_user};
SQL
}

cmd_start() {
  install_bins
  init_cluster
  mkdir -p "$PG_SOCK"
  chmod 700 "$PG_SOCK"

  if ! "$PG_BIN/pg_ctl" -D "$PG_DATA" status >/dev/null 2>&1; then
    echo "[pg_local] Starting PostgreSQL 18 on 127.0.0.1:${PG_PORT}..."
    "$PG_BIN/pg_ctl" -D "$PG_DATA" -l "$PG_LOG" -w -t 30 start
  else
    echo "[pg_local] PostgreSQL 18 is already running."
  fi

  ensure_role_and_db
  "$PG_BIN/pg_isready" -h 127.0.0.1 -p "$PG_PORT" -d "$PG_DB" -U "$PG_USER"
}

cmd_stop() {
  if [[ -d "$PG_DATA" ]] && "$PG_BIN/pg_ctl" -D "$PG_DATA" status >/dev/null 2>&1; then
    echo "[pg_local] Stopping PostgreSQL 18..."
    "$PG_BIN/pg_ctl" -D "$PG_DATA" -m fast -w stop
  else
    echo "[pg_local] PostgreSQL 18 is not running."
  fi
}

cmd_status() {
  if [[ ! -d "$PG_DATA" ]]; then
    echo "[pg_local] Cluster not initialized at $PG_DATA."
    return 1
  fi
  "$PG_BIN/pg_ctl" -D "$PG_DATA" status
  "$PG_BIN/pg_isready" -h 127.0.0.1 -p "$PG_PORT"
}

cmd_psql() {
  shift || true
  export PGPASSWORD="$PG_PASSWORD"
  exec "$PG_BIN/psql" -h 127.0.0.1 -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" "$@"
}

cmd_reset() {
  cmd_stop
  rm -rf "$PG_DATA" "$PG_SOCK"
  cmd_start
}

load_database_url

case "${1:-start}" in
  start)
    cmd_start
    ;;
  stop)
    cmd_stop
    ;;
  status)
    cmd_status
    ;;
  psql)
    cmd_psql "$@"
    ;;
  reset)
    cmd_reset
    ;;
  *)
    echo "Usage: $0 {start|stop|status|psql|reset}" >&2
    exit 1
    ;;
esac
