#!/bin/sh
set -eu

# Standardwerte für Benutzer-, Gruppen-ID und Zeitzone
PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
TZ="${TZ:-UTC}"
DATA_PATH="${DATA_DIR:-/app/data}"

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
  mkdir -p "${DATA_PATH}/vaults" "${DATA_PATH}/webdav-staging"
  exec "$@"
fi

# Datenverzeichnisse anlegen und Eigentümer auf PUID:PGID setzen
mkdir -p "${DATA_PATH}/vaults" "${DATA_PATH}/webdav-staging"
chown -R "${PUID}:${PGID}" "${DATA_PATH}"

echo "TresorRS startet mit PUID=${PUID}, PGID=${PGID}, TZ=${TZ}, DATA_DIR=${DATA_PATH}"

# Privilegien sauber auf PUID:PGID abgeben (exec erhält PID-Weiterleitung für tini/SIGTERM)
exec su-exec "${PUID}:${PGID}" "$@"
