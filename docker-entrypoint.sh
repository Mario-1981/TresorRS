#!/bin/sh
set -eu

# Standardwerte für Benutzer-, Gruppen-ID und Zeitzone
PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
TZ="${TZ:-UTC}"
DATA_PATH="${DATA_DIR:-/app/data}"
DB_TYPE_LOWER="$(printf '%s' "${DB_TYPE:-sqlite}" | tr '[:upper:]' '[:lower:]')"
STORAGE_TYPE_LOWER="$(printf '%s' "${STORAGE_TYPE:-local}" | tr '[:upper:]' '[:lower:]')"

# Zustandsloser Modus: MariaDB + Remote-Webstorage (S3 oder WebDAV) benötigt keinen lokalen Speicher im Container
STATELESS_MODE=0
if [ "$DB_TYPE_LOWER" = "mariadb" ] || [ "$DB_TYPE_LOWER" = "mysql" ]; then
  if [ "$STORAGE_TYPE_LOWER" = "s3" ] || [ "$STORAGE_TYPE_LOWER" = "webdav" ]; then
    STATELESS_MODE=1
  fi
fi

# Validierung: PUID und PGID müssen numerisch sein
case "$PUID" in
  ''|*[!0-9]*)
    echo "Fehler: PUID muss eine ganze Zahl sein (erhalten: '$PUID')." >&2
    exit 1
    ;;
esac

case "$PGID" in
  ''|*[!0-9]*)
    echo "Fehler: PGID muss eine ganze Zahl sein (erhalten: '$PGID')." >&2
    exit 1
    ;;
esac

# Zeitzone validieren (ohne Path-Traversal) und systemweit setzen, sofern als root gestartet
export TZ
case "$TZ" in
  *..*|/*)
    echo "Warnung: Ungültige Zeitzone '$TZ' ignoriert, nutze UTC." >&2
    export TZ="UTC"
    ;;
  *)
    ZONEINFO="/usr/share/zoneinfo/$TZ"
    if [ -f "$ZONEINFO" ]; then
      if [ "$(id -u)" -eq 0 ] && [ -w /etc ]; then
        ln -snf "$ZONEINFO" /etc/localtime 2>/dev/null || true
        printf '%s\n' "$TZ" > /etc/timezone 2>/dev/null || true
      fi
    else
      echo "Warnung: Zeitzone '$TZ' nicht in /usr/share/zoneinfo gefunden, nutze UTC." >&2
      export TZ="UTC"
    fi
    ;;
esac

# Sicherstellen, dass HOME gesetzt ist (auch für beliebige numerische UIDs ohne /etc/passwd-Eintrag)
export HOME="/app"

# Falls der Container bereits als Non-Root gestartet wurde (z. B. --user oder Kubernetes runAsNonRoot)
if [ "$(id -u)" -ne 0 ]; then
  if [ "$STATELESS_MODE" -eq 0 ]; then
    mkdir -p "${DATA_PATH}/vaults" "${DATA_PATH}/webdav-staging"
  else
    echo "TresorRS startet zustandslos (DB_TYPE=${DB_TYPE_LOWER}, STORAGE_TYPE=${STORAGE_TYPE_LOWER}, kein lokaler Speicher)"
  fi
  exec "$@"
fi

if [ "$STATELESS_MODE" -eq 0 ]; then
  # Lokale Datenverzeichnisse nur anlegen, wenn SQLite oder lokaler Dateispeicher aktiv ist
  mkdir -p "${DATA_PATH}/vaults" "${DATA_PATH}/webdav-staging"
  chown -R "${PUID}:${PGID}" "${DATA_PATH}"
  echo "TresorRS startet mit PUID=${PUID}, PGID=${PGID}, TZ=${TZ}, DB_TYPE=${DB_TYPE_LOWER}, STORAGE_TYPE=${STORAGE_TYPE_LOWER}, DATA_DIR=${DATA_PATH}"
else
  echo "TresorRS startet zustandslos mit PUID=${PUID}, PGID=${PGID}, TZ=${TZ}, DB_TYPE=${DB_TYPE_LOWER}, STORAGE_TYPE=${STORAGE_TYPE_LOWER} (kein lokaler Speicher erforderlich)"
fi

# Privilegien sauber auf PUID:PGID abgeben (exec erhält PID-Weiterleitung für tini/SIGTERM)
exec su-exec "${PUID}:${PGID}" "$@"
