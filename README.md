# TresorRS

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**TresorRS** ist ein webbasierter **KDBX 4.0 Passwortmanager** für Teams und Selbsthoster mit persönlichem Tresor pro Benutzer, nativer **WebDAV-Anbindung (RFC 4918)** für KeePass-Clients, feingranularen **Nur-Lese-Freigaben**, **SQLite & MariaDB** inkl. Live-Migration, **S3-kompatiblem Objektspeicher** für KDBX4-Dateien & WebDAV-Staging, **OpenID Connect (OIDC) SSO** sowie vollständiger **PWA-Unterstützung** für iPhone, iPad und Android.

---

## Funktionsumfang

- **Persönliche KDBX-4.0-Tresore pro Benutzer**
  - Echte KDBX-4.0-Verschlüsselung mit **Argon2id** sowie **AES-256-CBC** oder **ChaCha20**
  - Automatische, kryptografisch sichere Tresor-Passwortgenerierung pro Konto
  - Unterstützung für Ordner, benutzerdefinierte Felder (inkl. geschützter Felder), Dateianhänge, TOTP-2FA-Codes, SSH-Schlüssel (Ed25519/RSA) und Passkeys
- **WebDAV (RFC 4918) für KeePass-Clients**
  - Direkte Synchronisation der eigenen `.kdbx`-Datei mit **KeePassXC** (Desktop), **KeePassDX** (Android) sowie **Strongbox** / **KeePassium** (iOS/iPadOS)
  - Integrierter WebDAV-Selbsttest und schreibgeschützte/verriegelungsfähige Synchronisation
- **Granulare Freigaben (`Freigaben`)**
  - Teilen einzelner Einträge oder kompletter Ordner mit Benutzern oder Gruppen (abhängig von Benutzer- und Gruppenrechten)
  - Geteilte Einträge werden **nicht** automatisch in fremde KDBX-Dateien geschrieben, sondern erscheinen im Menüpunkt **Freigaben** und können dort manuell einmalig importiert werden
  - Standardmäßig werden nur **Benutzername, Passwort und URL** geteilt; weitere Felder, Anhänge, TOTP oder Notizen sind feingranular wählbar
  - Erneutes Teilen an denselben Empfänger aktualisiert die bestehende Freigabe statt Duplikate anzulegen
  - Beim Zurücknehmen einer Freigabe unterstützt ein Assistent beim gezielten Ändern aller tatsächlich geteilten geschützten Geheimnisse (optional überspringbar mit Warnhinweis)
- **Multi-Format- & KeePass-Import**
  - Import bestehender `.kdbx`-Dateien (inkl. Keyfile) sowie CSV/JSON-Exporte anderer Passwortmanager direkt in den eigenen Tresor
- **Passwortrichtlinien & Duplikaterkennung**
  - Verbindliche Anmeldepasswort-Richtlinie: mindestens **8 Zeichen** sowie mindestens **3 von 4 Zeichenklassen** (Großbuchstaben, Kleinbuchstaben, Ziffern, Sonderzeichen)
  - Eigener Menüpunkt **Doppelte Passwörter** zum Auffinden mehrfach genutzter Passwörter im Tresor
- **Flexible Datenbank (SQLite & MariaDB) & S3-Objektspeicher**
  - Out-of-the-Box mit eingebettetem **SQLite** (`node:sqlite`, keine externen Dienste nötig)
  - Optionaler Betrieb mit **MariaDB** sowie **bidirektionale Live-Migration** zwischen SQLite und MariaDB direkt über die Weboberfläche
  - **Echter S3-Support (AWS SigV4)** für alle Dateien außerhalb der Datenbank (`.kdbx`-Tresore und WebDAV-Staging) — kompatibel mit **AWS S3, MinIO, Hetzner Object Storage, Cloudflare R2, Garage, Ceph RGW, Backblaze B2 & Wasabi**, inkl. Verbindungstest, AES-256-GCM-verschlüsselter Speicherung des Secret Access Keys, **optionaler AES-256-GCM-Hüllenverschlüsselung & HMAC-SHA256-Dateinamen-Verschleierung** sowie **bidirektionaler Live-Migration (Lokal ↔ S3 & S3 ↔ S3)** mit SHA-256-Integritätsprüfung
- **Installierbare WebApp (PWA) für iPhone, iPad & Android**
  - Vollständiges Web-App-Manifest, Android-Maskable- und Apple-Touch-Icons, Safe-Area-Unterstützung (Notch/Dynamic Island), mobile Bottom-Navigation, Offline-Hinweis und In-App-Installationsanleitung
  - Aus Sicherheitsgründen werden `/api/*` und `/webdav/*` niemals im Service Worker gecacht

---

## Schnellstart mit Docker (Alpine Linux)

### 1. Schnellstart mit `docker run` (GHCR-Image)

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
  ghcr.io/<DEIN-GITHUB-USER>/<DEIN-REPO>:latest
```

Anschließend die Oberfläche unter `http://localhost:3000` öffnen und den Ersteinrichtungs-Assistenten abschließen.

### 2. Schnellstart mit `docker compose` (SQLite, empfohlen)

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

### 3. Schnellstart mit `docker compose` + MariaDB

```yaml
services:
  tresor-rs:
    image: ghcr.io/<DEIN-GITHUB-USER>/<DEIN-REPO>:latest
    container_name: tresor-rs
    restart: unless-stopped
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
      DATA_DIR: /app/data
      APP_URL: ${APP_URL:-http://localhost:3000}
      VAULT_ENCRYPTION_KEY: ${VAULT_ENCRYPTION_KEY:?Bitte VAULT_ENCRYPTION_KEY in .env setzen}
      DB_TYPE: mariadb
      MARIADB_HOST: mariadb
      MARIADB_PORT: "3306"
      MARIADB_USER: ${MARIADB_USER:-tresor}
      MARIADB_PASSWORD: ${MARIADB_PASSWORD:?Bitte MARIADB_PASSWORD in .env setzen}
      MARIADB_DATABASE: ${MARIADB_DATABASE:-tresor_rs}
    volumes:
      - tresor_data:/app/data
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
  tresor_data:
  mariadb_data:
```

`.env` anlegen und Stack starten:

```bash
cat <<EOF > .env
APP_URL=https://tresor.example.com
VAULT_ENCRYPTION_KEY=$(openssl rand -hex 32)
MARIADB_DATABASE=tresor_rs
MARIADB_USER=tresor
MARIADB_PASSWORD=$(openssl rand -hex 24)
MARIADB_ROOT_PASSWORD=$(openssl rand -hex 24)
EOF

docker compose up -d
```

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

## Automatischer Alpine-Container-Build über GitHub Actions

Der Workflow [`.github/workflows/docker-alpine.yml`](.github/workflows/docker-alpine.yml) baut automatisch ein minimales, gehärtetes Alpine-Linux-Image (`node:22-alpine`, Non-Root-Benutzer `tresor`, `tini` als Init-Prozess, Healthcheck auf `/api/health`):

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

## Umgebungsvariablen

Alle verfügbaren Variablen sind in [`.env.example`](.env.example) dokumentiert:

| Variable | Standard | Beschreibung |
| --- | --- | --- |
| `PUID` | `1000` | Benutzer-ID (UID), unter der TresorRS im Docker-Container läuft und Dateien in `/app/data` anlegt |
| `PGID` | `1000` | Gruppen-ID (GID), unter der TresorRS im Docker-Container läuft |
| `TZ` | `UTC` (`Europe/Berlin` in Compose) | IANA-Zeitzone im Container (z. B. `Europe/Berlin`) |
| `PORT` | `3000` | HTTP-Port des Servers |
| `DATA_DIR` | `data` (`/app/data` in Docker) | Persistentes Verzeichnis für SQLite-DB und KDBX4-Tresore |
| `APP_URL` | `http://localhost:3000` | Öffentliche URL (für WebDAV-Links & OIDC-Callbacks) |
| `VAULT_ENCRYPTION_KEY` | *(leer)* | Geheimschlüssel (≥ 32 Zeichen) zur ruhenden Verschlüsselung der automatisch generierten KDBX-Masterpasswörter |
| `ADMIN_PASSWORD` | *(leer)* | Optionales initiales Admin-Passwort (leer lassen für den Setup-Assistenten) |
| `OIDC_CLIENT_SECRET` | *(leer)* | Optionales OIDC-Client-Secret für externe Identity Provider (z. B. Keycloak, Authentik) |
| `DB_TYPE` | `sqlite` | Datenbank-Engine: `sqlite` oder `mariadb` |
| `SQLITE_PATH` | `data/tresor.db` | Pfad zur SQLite-Datenbankdatei |
| `MARIADB_HOST` | `127.0.0.1` | Hostname des MariaDB-Servers |
| `MARIADB_PORT` | `3306` | Port des MariaDB-Servers |
| `MARIADB_USER` | `tresor` | MariaDB-Benutzername |
| `MARIADB_PASSWORD` | *(leer)* | MariaDB-Passwort |
| `MARIADB_DATABASE` | `tresor_rs` | Name der MariaDB-Datenbank |
| `MARIADB_SSL` | `false` | TLS-Verbindung zu MariaDB aktivieren (`true` / `false`) |
| `STORAGE_TYPE` | `local` | Tresor-Speicher für KDBX4-Dateien & WebDAV-Staging: `local` oder `s3` |
| `S3_ENDPOINT` | *(leer)* | S3-Endpoint-URL (z. B. `https://fsn1.your-objectstorage.com` oder `http://minio:9000`; leer = AWS-Standard) |
| `S3_REGION` | `eu-central-1` | S3-Region (z. B. `eu-central-1`, `fsn1`, `auto`) |
| `S3_BUCKET` | *(leer)* | Name des S3-Buckets für `.kdbx`-Tresore und WebDAV-Staging |
| `S3_PREFIX` | `tresor/` | Optionales Schlüssel-Präfix innerhalb des Buckets |
| `S3_ACCESS_KEY_ID` | *(leer)* | S3 Access Key ID |
| `S3_SECRET_ACCESS_KEY` | *(leer)* | S3 Secret Access Key (hat Vorrang vor einem über das Webinterface verschlüsselt gespeicherten Schlüssel) |
| `S3_FORCE_PATH_STYLE` | `true` | Path-Style-URLs erzwingen (`true` für MinIO/Hetzner/R2/Garage/Ceph, `false` für AWS Virtual-Host) |
| `S3_ENCRYPT_OBJECTS` | `false` | Optionale zusätzliche AES-256-GCM-Verschlüsselung aller S3-Objekte (ohne sichtbaren KDBX4-Header, erfordert festen `VAULT_ENCRYPTION_KEY`) |
| `S3_OBFUSCATE_KEYS` | `false` | Optionale HMAC-SHA256-Verschleierung aller S3-Dateinamen & Pfade (`blobs/<hash>` ohne `.kdbx`-Endung, erfordert festen `VAULT_ENCRYPTION_KEY`) |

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
├── Dockerfile              # Multi-Stage Alpine-Linux-Container (node:22-alpine, PUID/PGID/TZ)
├── docker-entrypoint.sh    # Container-Entrypoint für PUID, PGID, TZ & su-exec Privilege-Drop
├── docker-compose.yml      # Compose-Setup inkl. optionalem MariaDB-Profil
├── LICENSE                 # MIT-Lizenz
├── .env.example            # Vorlage für Umgebungsvariablen
├── server.ts               # Express-Einstiegspunkt (API, WebDAV, SPA-Auslieferung)
├── server/                 # Backend-Module (KDBX4, WebDAV, SQLite/MariaDB, Import, Freigaben)
├── src/                    # React-Frontend (TypeScript, Tailwind CSS, PWA-Hooks)
├── public/                 # App-Icons (PWA, Maskable & Apple Touch Icons)
└── rust-backend/           # Referenz-Backend in Rust (inkl. Alpine-Dockerfile)
```

---

## Lizenz

Dieses Projekt steht unter der **MIT-Lizenz** — siehe die Datei [`LICENSE`](LICENSE) für Details.
