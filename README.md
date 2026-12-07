# TresorRS

**TresorRS** ist ein webbasierter **KDBX 4.0 Passwortmanager** für Teams und Selbsthoster mit persönlichem Tresor pro Benutzer, nativer **WebDAV-Anbindung (RFC 4918)** für KeePass-Clients, feingranularen **Nur-Lese-Freigaben**, **SQLite & MariaDB** inkl. Live-Migration, **OIDC/SAML-SSO** sowie vollständiger **PWA-Unterstützung** für iPhone, iPad und Android.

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
- **Flexible Datenbank (SQLite & MariaDB)**
  - Out-of-the-Box mit eingebettetem **SQLite** (`node:sqlite`, keine externen Dienste nötig)
  - Optionaler Betrieb mit **MariaDB** sowie **bidirektionale Live-Migration** zwischen SQLite und MariaDB direkt über die Weboberfläche
- **Installierbare WebApp (PWA) für iPhone, iPad & Android**
  - Vollständiges Web-App-Manifest, Android-Maskable- und Apple-Touch-Icons, Safe-Area-Unterstützung (Notch/Dynamic Island), mobile Bottom-Navigation, Offline-Hinweis und In-App-Installationsanleitung
  - Aus Sicherheitsgründen werden `/api/*` und `/webdav/*` niemals im Service Worker gecacht

---

## Schnellstart mit Docker (Alpine Linux)

### 1. Image direkt aus der GitHub Container Registry (GHCR) starten

```bash
docker run -d \
  --name tresor-rs \
  --restart unless-stopped \
  -p 3000:3000 \
  -v tresor_data:/app/data \
  -e APP_URL="https://tresor.example.com" \
  -e VAULT_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
  ghcr.io/<DEIN-GITHUB-USER>/<DEIN-REPO>:latest
```

Anschließend die Oberfläche unter `http://localhost:3000` öffnen und den Ersteinrichtungs-Assistenten abschließen.

### 2. Betrieb mit Docker Compose (SQLite)

1. `.env.example` nach `.env` kopieren und mindestens `VAULT_ENCRYPTION_KEY` (≥ 32 Zeichen) sowie `APP_URL` setzen:
   ```bash
   cp .env.example .env
   ```
2. Container starten (baut lokal oder zieht das konfigurierte GHCR-Image):
   ```bash
   docker compose up -d --build
   ```

### 3. Betrieb mit Docker Compose + MariaDB

In `.env` zusätzlich `DB_TYPE="mariadb"`, `MARIADB_PASSWORD` und `MARIADB_ROOT_PASSWORD` setzen und mit dem Profil `mariadb` starten:

```bash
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
├── Dockerfile              # Multi-Stage Alpine-Linux-Container (node:22-alpine, Non-Root)
├── docker-compose.yml      # Compose-Setup inkl. optionalem MariaDB-Profil
├── .env.example            # Vorlage für Umgebungsvariablen
├── server.ts               # Express-Einstiegspunkt (API, WebDAV, SPA-Auslieferung)
├── server/                 # Backend-Module (KDBX4, WebDAV, SQLite/MariaDB, Import, Freigaben)
├── src/                    # React-Frontend (TypeScript, Tailwind CSS, PWA-Hooks)
├── public/                 # App-Icons (PWA, Maskable & Apple Touch Icons)
└── rust-backend/           # Referenz-Backend in Rust (inkl. Alpine-Dockerfile)
```
