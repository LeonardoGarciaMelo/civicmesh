#!/usr/bin/env bash
# Creates one database and one owner role per service (database-per-service, docs/adr/0003).
#
# Runs once, when the Postgres data volume is first initialized. To re-run it, remove the volume:
#   docker compose --env-file .env -f infra/compose/compose.yaml down -v
#
# Input: CIVICMESH_DATABASES="trustca:secret1 identity:secret2"
set -euo pipefail

for entry in ${CIVICMESH_DATABASES}; do
  name="${entry%%:*}"
  password="${entry#*:}"

  if [[ ! "${name}" =~ ^[a-z][a-z0-9_]*$ ]]; then
    echo "Invalid database name '${name}': use lowercase letters, digits and underscores." >&2
    exit 1
  fi
  if [[ -z "${password}" || "${password}" == "${entry}" ]]; then
    echo "Missing password for database '${name}'. Expected format name:password." >&2
    exit 1
  fi

  echo "Creating database and role '${name}'"
  # psql variables (:'pw', :"name") quote values safely — no string concatenation into SQL.
  psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname postgres \
    -v name="${name}" -v pw="${password}" <<'SQL'
CREATE ROLE :"name" WITH LOGIN PASSWORD :'pw';
CREATE DATABASE :"name" OWNER :"name";
REVOKE ALL ON DATABASE :"name" FROM PUBLIC;
SQL
done
