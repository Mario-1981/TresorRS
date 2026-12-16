# TresorRS

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**TresorRS** ist ein webbasierter **KDBX 4.0 Passwortmanager** für Teams und Selbsthoster mit persönlichem Tresor pro Benutzer, nativer **WebDAV-Anbindung (RFC 4918)** für KeePass-Clients, feingranularen **Nur-Lese-Freigaben**, **SQLite & MariaDB** (rein über Umgebungsvariablen konfiguriert inkl. Datenbank-Sync), **S3-kompatiblem Objektspeicher & externem WebDAV-Speicher** für **vollständig zustandslosen (stateless) Container-Betrieb**, **OpenID Connect (OIDC) SSO** sowie vollständiger **PWA-Unterstützung** für iPhone, iPad und Android.

---

## Funktionsumfang

- **Persönliche KDBX-4.0-Tresore pro Benutzer**
  - Echte KDBX-4.0-Verschlüsselung mit **Argon2id** sowie **AES-256-CBC** oder **ChaCha20**
  - Automatische, kryptografisch sichere Tresor-Passwortgenerierung pro Konto
  - **Verschachtelte Ordner/Gruppen** (beliebige Tiefe wie in KeePassXC), **Papierkorb** (Wiederherstellen & endgültiges Leeren) sowie **Eintragsverlauf / Passwort-Historie** (ältere Versionen einsehen & wiederherstellen)
  - Unterstützung für benutzerdefinierte Felder (inkl. geschützter Felder), Dateianhänge, TOTP-2FA-Codes, SSH-Schlüssel (Ed25519/RSA) und Passkeys
- **WebDAV (RFC 4918) für KeePass-Clients**
  - Direkte Synchronisation der eigenen `.kdbx`-Datei mit **KeePassXC** (Desktop), **KeePassDX** (Android) sowie **Strongbox** / **KeePassium** (iOS/iPadOS)
  - Integrierter WebDAV-Selbsttest und verriegelungsfähige Synchronisation
- **Granulare Freigaben (`Freigaben`)**
  - Teilen einzelner Einträge oder kompletter Ordner mit Benutzern oder Gruppen (abhängig von Benutzer- und Gruppenrechten)
  - Geteilte Einträge werden **nicht** automatisch in fremde KDBX-Dateien geschrieben, sondern erscheinen im Menüpunkt **Freigaben** und können dort manuell einmalig importiert werden
  - Standardmäßig werden nur **Benutzername, Passwort und URL** geteilt; weitere Felder, Anhänge, TOTP oder Notizen sind feingranular wählbar
  - Erneutes Teilen an denselben Empfänger aktualisiert die bestehende Freigabe statt Duplikate anzulegen
  - Beim Zurücknehmen einer Freigabe unterstützt ein Assistent beim gezielten Ändern aller tatsächlich geteilten geschützten Geheimnisse (optional überspringbar mit Warnhinweis)
- **Multi-Format- & KeePass-Import**
  - Import bestehender `.kdbx`-Dateien (inkl. Keyfile) sowie CSV/JSON-Exporte anderer Passwortmanager direkt in den eigenen Tresor
- **Authentifizierung, Persistente Sitzungen & Passwortrichtlinien**
  - Lokale Anmeldung oder **OpenID Connect (OIDC) SSO** mit Gruppen-Zuordnung, automatischer Benutzeranlage und Unterstützung für klassische (`RS*`, `PS*`, `ES*`, `EdDSA`) sowie **quantensichere Post-Quantum-Signaturalgorithmen (`ML-DSA-65`, `ML-DSA-87`, `ML-DSA-44` nach FIPS 204 / RFC 9964, kompatibel mit Pocket ID)**
  - Datenbank-gestützte **HttpOnly-Cookie-Sitzungen** mit konfigurierbarem Timeout und optionaler Sliding-Session-Verlängerung (überleben Container-Neustarts und arbeiten nahtlos über mehrere Instanzen mit MariaDB)
  - Verbindliche Anmeldepasswort-Richtlinie: mindestens **8 Zeichen** sowie mindestens **3 von 4 Zeichenklassen** (Großbuchstaben, Kleinbuchstaben, Ziffern, Sonderzeichen)
  - Eigener Menüpunkt **Doppelte Passwörter** zum Auffinden mehrfach genutzter Passwörter im Tresor
- **Datenbank (SQLite & MariaDB) & Zustandsloser Remote-Speicher (S3 / WebDAV)**
  - Datenbanktyp (`DB_TYPE=sqlite|mariadb`) und Verbindungsdaten werden **ausschließlich über Umgebungsvariablen** verwaltet; im Webinterface stehen schreibgeschützter Status, **Datenbank-Sync (`SQLite ↔ MariaDB`)** und **Offline-SQL-Export** zur Verfügung
  - **S3-kompatibler Objektspeicher (AWS SigV4)** für alle Dateien außerhalb der SQL-Datenbank (`.kdbx`-Tresore & WebDAV-Staging) — kompatibel mit **AWS S3, MinIO, Hetzner Object Storage, Cloudflare R2, Garage, Ceph RGW, Backblaze B2 & Wasabi**
  - **Externer WebDAV-Speicher (RFC 4918)** für `.kdbx`-Tresore & WebDAV-Staging — kompatibel mit **Nextcloud, ownCloud/oCIS, Hetzner Storage Box & Apache/Nginx WebDAV**
  - Beide Remote-Speicher unterstützen **optionale AES-256-GCM-Hüllenverschlüsselung**, **HMAC-SHA256-Dateinamen-Verschleierung** sowie **Live-Migration (`Lokal ↔ S3 ↔ WebDAV`)** mit SHA-256-Integritätsprüfung
  - **100 % zustandsloser Container-Betrieb**: Sobald `DB_TYPE=mariadb` und `STORAGE_TYPE=s3` oder `STORAGE_TYPE=webdav` gesetzt sind, legt TresorRS keinerlei lokale Dateien an — es wird **kein Docker-Volume** benötigt und der Container läuft selbst mit `read_only: true`
- **Installierbare WebApp (PWA) für iPhone, iPad & Android**
  - Vollständiges Web-App-Manifest, Android-Maskable- und Apple-Touch-Icons, Safe-Area-Unterstützung (Notch/Dynamic Island), mobile Bottom-Navigation, Offline-Hinweis und In-App-Installationsanleitung
  - Aus Sicherheitsgründen werden `/api/*` und `/webdav/*` niemals im Service Worker gecacht

---

## Schnellstart mit Docker (Alpine Linux)

### 1. Schnellstart mit `docker run` (SQLite + lokaler Speicher)

```bash
docker run -d \
  --name tresor-rs \
  --restart unless-stopped \
  -p 3000:3000 \
  -v tresor_data:/app/data \
  -e PUID=1000 \
  -e PGID=1000 \
  -e TZ="Europe/Berlin" \
  -e APP_URL="https://tresor.example.com" \
  -e VAULT_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
  -e DB_TYPE="sqlite" \
  -e STORAGE_TYPE="local" \
  ghcr.io/<DEIN-GITHUB-USER>/<DEIN-REPO>:latest
```

Anschließend die Oberfläche unter `http://localhost:3000` öffnen und den Ersteinrichtungs-Assistenten abschließen.

### 2. Schnellstart mit `docker compose` (SQLite + lokaler Speicher)

Erstelle eine `docker-compose.yml` auf deinem Server (ohne das Repository klonen zu müssen):

```yaml
services:
  tresor-rs:
    image: ghcr.io/<DEIN-GITHUB-USER>/<DEIN-REPO>:latest
    container_name: tresor-rs
    restart: unless-stopped
    ports:
      - "3000:3000"
    environment:
      NODE_ENV: production
      PORT: "3000"
      PUID: ${PUID:-1000}
      PGID: ${PGID:-1000}
      TZ: ${TZ:-Europe/Berlin}
      DATA_DIR: /app/data
      APP_URL: ${APP_URL:-http://localhost:3000}
      VAULT_ENCRYPTION_KEY: ${VAULT_ENCRYPTION_KEY:?Bitte VAULT_ENCRYPTION_KEY in .env setzen}
      DB_TYPE: sqlite
      SQLITE_PATH: /app/data/tresor.db
      STORAGE_TYPE: local
    volumes:
      - tresor_data:/app/data
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "wget", "--no-verbose", "--tries=1", "--spider", "http://127.0.0.1:3000/api/health"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 15s

volumes:
  tresor_data:
```

Erzeuge eine `.env`-Datei mit sicherem Verschlüsselungsschlüssel und starte den Container:

```bash
cat <<EOF > .env
APP_URL=https://tresor.example.com
VAULT_ENCRYPTION_KEY=$(openssl rand -hex 32)
EOF

docker compose up -d
```

**Update auf eine neue Version:**

```bash
docker compose pull && docker compose up -d
```

*(Bei privaten GHCR-Paketen einmalig vorab mit `echo "<GITHUB_PAT>" | docker login ghcr.io -u <DEIN-GITHUB-USER> --password-stdin` anmelden.)*

### 3. Zustandsloser Betrieb ohne lokales Volume (MariaDB + S3 oder WebDAV)

Wenn `DB_TYPE=mariadb` mit `STORAGE_TYPE=s3` oder `STORAGE_TYPE=webdav` kombiniert wird, speichert TresorRS **alle** Metadaten, Sitzungen und Einstellungen in MariaDB sowie **alle** `.kdbx`-Tresore und WebDAV-Staging-Dateien im Remote-Speicher. Der Container benötigt **kein Volume** und kann sogar mit `read_only: true` betrieben werden:

```yaml
services:
  tresor-rs:
    image: ghcr.io/<DEIN-GITHUB-USER>/<DEIN-REPO>:latest
    container_name: tresor-rs
    restart: unless-stopped
    read_only: true
    depends_on:
      mariadb:
        condition: service_healthy
    ports:
      - "3000:3000"
    environment:
      NODE_ENV: production
      PORT: "3000"
      PUID: ${PUID:-1000}
      PGID: ${PGID:-1000}
      TZ: ${TZ:-Europe/Berlin}
      APP_URL: ${APP_URL:-https://tresor.example.com}
      VAULT_ENCRYPTION_KEY: ${VAULT_ENCRYPTION_KEY:?Bitte VAULT_ENCRYPTION_KEY in .env setzen}

      # Metadaten-Datenbank (rein über ENV gesteuert)
      DB_TYPE: mariadb
      MARIADB_HOST: mariadb
      MARIADB_PORT: "3306"
      MARIADB_USER: ${MARIADB_USER:-tresor}
      MARIADB_PASSWORD: ${MARIADB_PASSWORD:?Bitte MARIADB_PASSWORD in .env setzen}
      MARIADB_DATABASE: ${MARIADB_DATABASE:-tresor_rs}
      MARIADB_SSL: ${MARIADB_SSL:-false}

      # Variante A: S3-Objektspeicher ("s3")
      STORAGE_TYPE: ${STORAGE_TYPE:-s3}
      S3_ENDPOINT: ${S3_ENDPOINT:-https://fsn1.your-objectstorage.com}
      S3_REGION: ${S3_REGION:-fsn1}
      S3_BUCKET: ${S3_BUCKET:-tresor-vaults}
      S3_PREFIX: ${S3_PREFIX:-tresor/}
      S3_ACCESS_KEY_ID: ${S3_ACCESS_KEY_ID:-}
      S3_SECRET_ACCESS_KEY: ${S3_SECRET_ACCESS_KEY:-}
      S3_FORCE_PATH_STYLE: ${S3_FORCE_PATH_STYLE:-true}
      S3_ENCRYPT_OBJECTS: ${S3_ENCRYPT_OBJECTS:-true}
      S3_OBFUSCATE_KEYS: ${S3_OBFUSCATE_KEYS:-true}

      # Variante B: Externer WebDAV-Speicher (stattdessen STORAGE_TYPE=webdav setzen)
      WEBDAV_STORAGE_URL: ${WEBDAV_STORAGE_URL:-}
      WEBDAV_STORAGE_USERNAME: ${WEBDAV_STORAGE_USERNAME:-}
      WEBDAV_STORAGE_PASSWORD: ${WEBDAV_STORAGE_PASSWORD:-}
      WEBDAV_STORAGE_PREFIX: ${WEBDAV_STORAGE_PREFIX:-tresor/}
      WEBDAV_STORAGE_ENCRYPT_OBJECTS: ${WEBDAV_STORAGE_ENCRYPT_OBJECTS:-true}
      WEBDAV_STORAGE_OBFUSCATE_KEYS: ${WEBDAV_STORAGE_OBFUSCATE_KEYS:-true}
    # Kein "volumes:" für tresor-rs erforderlich!
    security_opt:
      - no-new-privileges:true

  mariadb:
    image: mariadb:11
    container_name: tresor-rs-mariadb
    restart: unless-stopped
    environment:
      MARIADB_DATABASE: ${MARIADB_DATABASE:-tresor_rs}
      MARIADB_USER: ${MARIADB_USER:-tresor}
      MARIADB_PASSWORD: ${MARIADB_PASSWORD:?Bitte MARIADB_PASSWORD in .env setzen}
      MARIADB_ROOT_PASSWORD: ${MARIADB_ROOT_PASSWORD:?Bitte MARIADB_ROOT_PASSWORD in .env setzen}
    volumes:
      - mariadb_data:/var/lib/mysql
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"]
      interval: 15s
      timeout: 5s
      retries: 5
      start_period: 20s

volumes:
  mariadb_data:
```

> **Hinweis zum Wechsel von SQLite auf MariaDB:** Setze zunächst `MARIADB_*` in der Umgebung (während `DB_TYPE=sqlite` noch aktiv ist), starte im Webinterface unter **Datenbank & Tresor-Speicher** die **Datenbank-Synchronisation** (sowie ggf. die Speicher-Migration nach S3/WebDAV) und stelle anschließend `DB_TYPE=mariadb` und `STORAGE_TYPE=s3` (bzw. `webdav`) in der Container-Umgebung um.

### 4. Direkt aus dem geklonten Repository bauen

Im Repository liegt bereits eine fertige [`docker-compose.yml`](docker-compose.yml) (inkl. optionalem MariaDB-Profil):

```bash
cp .env.example .env
# In .env mindestens VAULT_ENCRYPTION_KEY und APP_URL eintragen

# Mit SQLite bauen & starten:
docker compose up -d --build

# Oder mit MariaDB-Profil bauen & starten:
docker compose --profile mariadb up -d --build
```

---

## Umgebungsvariablen

Alle Standard-Variablen sind ebenfalls in [`.env.example`](.env.example) hinterlegt.

### Allgemein & Container

| Variable | Standard | Beschreibung |
| --- | --- | --- |
| `NODE_ENV` | `development` (`production` in Docker) | Laufzeitmodus (`production` aktiviert statische Auslieferung & gehärtete Cookie-Einstellungen) |
| `PORT` | `3000` | HTTP-Listen-Port des Servers |
| `PUID` | `1000` | Benutzer-ID (UID), unter der TresorRS im Docker-Container läuft |
| `PGID` | `1000` | Gruppen-ID (GID), unter der TresorRS im Docker-Container läuft |
| `TZ` | `UTC` (`Europe/Berlin` in Compose) | IANA-Zeitzone im Container (z. B. `Europe/Berlin`) |
| `APP_URL` | `http://localhost:3000` | Öffentliche Basis-URL von TresorRS (verwendet für WebDAV-URLs, OIDC-Redirect-URI & `Secure`-Cookie-Erkennung) |
| `DATA_DIR` | `data` (`/app/data` in Docker) | Lokales Datenverzeichnis (nur benötigt bei `DB_TYPE=sqlite` oder `STORAGE_TYPE=local`) |

### Sicherheit, Authentifizierung & OIDC SSO

| Variable | Standard | Beschreibung |
| --- | --- | --- |
| `VAULT_ENCRYPTION_KEY` | *(leer — dringend setzen!)* | Geheimschlüssel (mind. 16, empfohlen ≥ 32 Zeichen, z. B. `openssl rand -hex 32`) zur AES-256-GCM-Verschlüsselung der KDBX4-Masterpasswörter, WebDAV-Tokens, gespeicherten S3/WebDAV/OIDC-Secrets sowie der optionalen Remote-Objektverschlüsselung |
| `ADMIN_PASSWORD` | *(leer)* | Optionales initiales oder überschreibendes Passwort für das Administratorkonto (leer lassen, um den grafischen Ersteinrichtungs-Assistenten zu nutzen) |
| `OIDC_CLIENT_SECRET` | *(leer)* | Optionales OIDC-Client-Secret für externe Identity Provider (z. B. Keycloak, Authentik, Entra ID); hat Vorrang vor einem im Webinterface verschlüsselt gespeicherten Secret |
| `OIDC_ALLOW_INSECURE_HTTP` | `false` | Nur für lokale Tests: erlaubt unverschlüsselte `http://`-OIDC-Issuer-URLs (`true` / `false`) |

### Metadaten-Datenbank (ausschließlich über Umgebungsvariablen)

> Datenbanktyp und Zugangsdaten werden nicht im Webinterface bearbeitet und nicht lokal in Dateien abgelegt. Bei `DB_TYPE=mariadb` bricht der Start mit einer klaren Fehlermeldung ab, wenn MariaDB nicht konfiguriert oder nicht erreichbar ist (kein stilles Zurückfallen auf lokale SQLite-Dateien).

| Variable | Standard | Beschreibung |
| --- | --- | --- |
| `DB_TYPE` | `sqlite` | Aktive Datenbank-Engine: `sqlite` (eingebettet) oder `mariadb` (auch `mysql` wird akzeptiert) |
| `SQLITE_PATH` | `data/tresor.db` | Dateiname/Pfad der SQLite-Datenbank innerhalb von `DATA_DIR` (genutzt bei `DB_TYPE=sqlite` oder als Sync-Ziel) |
| `MARIADB_HOST` | `127.0.0.1` | Hostname oder IP-Adresse des MariaDB-/MySQL-Servers (erforderlich bei `DB_TYPE=mariadb` und für DB-Sync) |
| `MARIADB_PORT` | `3306` | TCP-Port des MariaDB-Servers |
| `MARIADB_USER` | `tresor` | MariaDB-Benutzername |
| `MARIADB_PASSWORD` | *(leer)* | MariaDB-Passwort |
| `MARIADB_DATABASE` | `tresor_rs` | Name der MariaDB-Datenbank |
| `MARIADB_SSL` | `false` | TLS/SSL-Verschlüsselung für die MariaDB-Verbindung erzwingen (`true` / `false`) |

### Tresor- & WebDAV-Staging-Speicher — Auswahl & S3

| Variable | Standard | Beschreibung |
| --- | --- | --- |
| `STORAGE_TYPE` | `local` | Speicher-Backend für alle `.kdbx`-Tresore und WebDAV-Staging-Dateien: `local`, `s3` oder `webdav` |
| `S3_ENDPOINT` | *(leer)* | S3-Endpoint-URL (z. B. `https://fsn1.your-objectstorage.com` oder `http://minio:9000`; leer = AWS-Standard-Endpoint der Region) |
| `S3_REGION` | `eu-central-1` | S3-Region (z. B. `eu-central-1`, `fsn1`, `auto`) |
| `S3_BUCKET` | *(leer)* | Name des S3-Buckets |
| `S3_PREFIX` | `tresor/` | Optionaler Ordner-Präfix innerhalb des Buckets (z. B. `tresor/`) |
| `S3_ACCESS_KEY_ID` | *(leer)* | S3 Access Key ID |
| `S3_SECRET_ACCESS_KEY` | *(leer)* | S3 Secret Access Key (hat Vorrang vor einem über das Webinterface verschlüsselt in der DB gespeicherten Schlüssel) |
| `S3_FORCE_PATH_STYLE` | `true` | Path-Style-URLs erzwingen (`true` für MinIO/Hetzner/R2/Garage/Ceph, `false` für AWS Virtual-Host) |
| `S3_ENCRYPT_OBJECTS` | `false` | Zusätzliche AES-256-GCM-Hüllenverschlüsselung aller S3-Objekte (ohne sichtbaren KDBX4-Header; erfordert festen `VAULT_ENCRYPTION_KEY`) |
| `S3_OBFUSCATE_KEYS` | `false` | HMAC-SHA256-Verschleierung aller S3-Dateinamen & Pfade (`blobs/<hash>` ohne `.kdbx`-Endung; erfordert festen `VAULT_ENCRYPTION_KEY`) |

### Tresor- & WebDAV-Staging-Speicher — Externer WebDAV-Speicher

| Variable | Standard | Beschreibung |
| --- | --- | --- |
| `WEBDAV_STORAGE_URL` | *(leer)* | Basis-URL des externen WebDAV-Speichers (z. B. `https://cloud.example.com/remote.php/dav/files/tresor` oder `https://u123456.your-storagebox.de`) |
| `WEBDAV_STORAGE_USERNAME` | *(leer)* | WebDAV-Benutzername für HTTP Basic Auth |
| `WEBDAV_STORAGE_PASSWORD` | *(leer)* | WebDAV-Passwort bzw. App-Passwort (hat Vorrang vor einem über das Webinterface verschlüsselt in der DB gespeicherten Passwort) |
| `WEBDAV_STORAGE_PREFIX` | `tresor/` | Optionaler Unterordner-Präfix auf dem WebDAV-Server (wird automatisch per `MKCOL` angelegt) |
| `WEBDAV_STORAGE_ENCRYPT_OBJECTS` | `false` | Zusätzliche AES-256-GCM-Hüllenverschlüsselung aller auf WebDAV abgelegten Dateien (erfordert festen `VAULT_ENCRYPTION_KEY`) |
| `WEBDAV_STORAGE_OBFUSCATE_KEYS` | `false` | HMAC-SHA256-Verschleierung aller Dateinamen & Pfade auf dem WebDAV-Server (`blobs/<hash>` ohne `.kdbx`-Endung; erfordert festen `VAULT_ENCRYPTION_KEY`) |

### Erweiterte / Entwicklungs-Variablen

| Variable | Standard | Beschreibung |
| --- | --- | --- |
| `STORAGE_ALLOW_LOOPBACK` | `false` | Nur für lokale Tests: erlaubt `localhost` / `127.0.0.1` als S3- oder WebDAV-Speicher-Ziel (Cloud-Metadaten-Adressen bleiben immer gesperrt; alternativ auch spezifisch via `S3_ALLOW_LOOPBACK` oder `WEBDAV_STORAGE_ALLOW_LOOPBACK`) |

---

## Automatischer Alpine-Container-Build über GitHub Actions

Der Workflow [`.github/workflows/docker-alpine.yml`](.github/workflows/docker-alpine.yml) baut automatisch ein minimales, gehärtetes Alpine-Linux-Image (`node:22-alpine`, Non-Root über `PUID`/`PGID` & `su-exec`, `tini` als Init-Prozess, Healthcheck auf `/api/health`):

- **Pull Requests (`main` / `master`)**: Baut den Alpine-Container und führt einen automatischen Smoke-Test gegen `/api/health`, `/api/auth/status` und `/manifest.webmanifest` durch.
- **Push auf `main` / `master` oder Git-Tag `v*.*.*`**: Führt den Smoke-Test aus, baut Multi-Arch-Images für **`linux/amd64`** und **`linux/arm64`** und pusht sie über `${{ secrets.GITHUB_TOKEN }}` direkt in die **GitHub Container Registry (`ghcr.io`)** (funktioniert sowohl in privaten als auch öffentlichen Repositories).
- **Manueller Start**: Jederzeit über den GitHub-Tab **Actions → Build & Publish Alpine Docker Container → Run workflow** (optional mit eigenem Tag).

Es müssen keine zusätzlichen Registry-Secrets in GitHub angelegt werden.

---

## Lokale Entwicklung

**Voraussetzung:** Node.js **22+** (für natives `node:sqlite` und TypeScript-Ausführung).

```bash
# Abhängigkeiten installieren
npm install

# Entwicklungsserver starten (Express + Vite auf Port 3000)
npm run dev

# Typprüfung
npm run lint

# Produktions-Build erstellen und mit nativem Node.js starten
npm run build
NODE_ENV=production npm start
```

---

## WebApp (PWA) auf Smartphone & Tablet installieren

- **Android (Chrome / Edge):** Direkt über den Button **Als App installieren** in TresorRS oder über das Browser-Menü (*App installieren*).
- **iPhone & iPad (Safari):** TresorRS in Safari öffnen, auf das **Teilen**-Symbol tippen und **Zum Home-Bildschirm** wählen. Die App öffnet anschließend im Vollbild-Standalone-Modus.

---

## Projektstruktur

```text
.
├── .github/workflows/
│   └── docker-alpine.yml   # GitHub Actions Multi-Arch Alpine-Build & GHCR-Publish
├── Dockerfile              # Multi-Stage Alpine-Linux-Container (node:22-alpine, PUID/PGID/TZ, stateless-fähig)
├── docker-entrypoint.sh    # Container-Entrypoint für PUID, PGID, TZ & Stateless-Erkennung
├── docker-compose.yml      # Compose-Setup inkl. optionalem MariaDB-Profil & S3/WebDAV-ENVs
├── LICENSE                 # MIT-Lizenz
├── .env.example            # Vorlage für alle Umgebungsvariablen
├── server.ts               # Express-Einstiegspunkt (API, WebDAV, SPA-Auslieferung)
├── server/                 # Backend-Module (KDBX4, WebDAV, SQLite/MariaDB, S3/WebDAV-Storage, OIDC, Import, Freigaben)
├── src/                    # React-Frontend (TypeScript, Tailwind CSS, PWA-Hooks)
├── public/                 # App-Icons (PWA, Maskable & Apple Touch Icons)
└── rust-backend/           # Referenz-Backend in Rust (inkl. Alpine-Dockerfile)
```

---

## Lizenz

Dieses Projekt steht unter der **MIT-Lizenz** — siehe die Datei [`LICENSE`](LICENSE) für Details.
