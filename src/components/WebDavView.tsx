import React, { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  FolderSync,
  KeyRound,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { api } from '../api';
import type { VaultCredentialsResponse, WebDavSelfTestResponse } from '../types';
import { formatBytes, formatDateTime } from '../utils/password';

interface WebDavViewProps {
  onVaultChanged: () => void;
}

type ClientTab = 'keepassxc' | 'keepassdx' | 'strongbox' | 'curl';

export function WebDavView({ onVaultChanged }: WebDavViewProps) {
  const [creds, setCreds] = useState<VaultCredentialsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Auto-hide KDBX4 password timer (30s)
  const [showKdbxPassword, setShowKdbxPassword] = useState(false);
  const [hideCountdown, setHideCountdown] = useState(0);
  const [showWebDavToken, setShowWebDavToken] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [rotatingKdbx, setRotatingKdbx] = useState(false);
  const [rotatingToken, setRotatingToken] = useState(false);
  const [confirmRotateKdbx, setConfirmRotateKdbx] = useState(false);
  const [downloading, setDownloading] = useState(false);

  const [selfTest, setSelfTest] = useState<WebDavSelfTestResponse | null>(null);
  const [testing, setTesting] = useState(false);
  const [clientTab, setClientTab] = useState<ClientTab>('keepassxc');

  const loadCredentials = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getCredentials();
      setCreds(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Zugangsdaten konnten nicht geladen werden');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadCredentials();
  }, []);

  useEffect(() => {
    if (!showKdbxPassword) {
      setHideCountdown(0);
      return;
    }
    setHideCountdown(30);
    const interval = window.setInterval(() => {
      setHideCountdown((prev) => {
        if (prev <= 1) {
          setShowKdbxPassword(false);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(interval);
  }, [showKdbxPassword]);

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
    } catch {
      setError('Kopieren in die Zwischenablage fehlgeschlagen');
    }
  };

  const handleRotateKdbxPassword = async () => {
    setRotatingKdbx(true);
    setError(null);
    try {
      const res = await api.rotateKdbxPassword();
      setCreds((prev) =>
        prev
          ? {
              ...prev,
              kdbxPassword: res.kdbxPassword,
              kdbxPasswordRotatedAt: res.kdbxPasswordRotatedAt,
            }
          : prev
      );
      setConfirmRotateKdbx(false);
      setShowKdbxPassword(true);
      onVaultChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'KDBX4-Passwort konnte nicht rotiert werden');
    } finally {
      setRotatingKdbx(false);
    }
  };

  const handleRotateWebDavToken = async () => {
    setRotatingToken(true);
    setError(null);
    try {
      const res = await api.rotateWebDavToken();
      setCreds((prev) =>
        prev
          ? {
              ...prev,
              webdavToken: res.webdavToken,
              webdavTokenRotatedAt: res.webdavTokenRotatedAt,
            }
          : prev
      );
      setShowWebDavToken(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'WebDAV-Token konnte nicht rotiert werden');
    } finally {
      setRotatingToken(false);
    }
  };

  const handleDownload = async () => {
    if (!creds) return;
    setDownloading(true);
    setError(null);
    try {
      await api.downloadKdbx(creds.username);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download fehlgeschlagen');
    } finally {
      setDownloading(false);
    }
  };

  const handleSelfTest = async () => {
    setTesting(true);
    setError(null);
    try {
      const result = await api.runWebDavSelfTest();
      setSelfTest(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Selbsttest fehlgeschlagen');
    } finally {
      setTesting(false);
    }
  };

  if (loading || !creds) {
    return (
      <div className="space-y-6">
        <div className="h-44 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
        <div className="h-64 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
          {error}
        </div>
      )}

      {/* Primary Focal Anchor: Auto-Generated KDBX4 Database Master Password */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 max-w-2xl">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-blue-700 dark:text-blue-400" />
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Automatisch generiertes KDBX4-Datenbankpasswort
              </h2>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Dieses 32-Zeichen-Passwort wurde automatisch für Ihre persönliche KDBX4-Datei erzeugt.
              Verwenden Sie es beim Öffnen der Datei in KeePassXC, KeePassDX, Strongbox oder KeePass 2.
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleDownload}
              disabled={downloading}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{downloading ? 'Lädt…' : `${creds.username}.kdbx herunterladen`}</span>
            </button>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center gap-3 p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
          <div className="flex-1 min-w-0">
            <div className="font-mono text-sm sm:text-base font-medium tracking-wide text-slate-900 dark:text-slate-100 break-all select-all">
              {showKdbxPassword ? creds.kdbxPassword : '••••••••••••••••••••••••••••••••'}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              <span>32 Zeichen · Argon2id</span>
              <span aria-hidden="true">·</span>
              <span>Zuletzt rotiert: {formatDateTime(creds.kdbxPasswordRotatedAt)}</span>
              {showKdbxPassword && hideCountdown > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="text-amber-700 dark:text-amber-400">
                    Wird automatisch verborgen in {hideCountdown} s
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setShowKdbxPassword((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap"
            >
              {showKdbxPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
              <span>{showKdbxPassword ? 'Verbergen' : 'Anzeigen'}</span>
            </button>

            <button
              type="button"
              onClick={() => void copyText('kdbx-pw', creds.kdbxPassword)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap"
            >
              {copiedKey === 'kdbx-pw' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                  <span>Kopiert</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Kopieren</span>
                </>
              )}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Bei einer Rotation wird Ihre KDBX4-Datei serverseitig sofort neu verschlüsselt; verbundene
            KeePass-Clients müssen danach das neue Passwort verwenden.
          </span>

          {confirmRotateKdbx ? (
            <div className="flex items-center gap-2 shrink-0">
              <span className="text-xs font-medium text-amber-700 dark:text-amber-400">
                Neu verschlüsseln bestätigen?
              </span>
              <button
                type="button"
                onClick={handleRotateKdbxPassword}
                disabled={rotatingKdbx}
                className="px-3 py-1.5 text-xs font-medium text-white bg-amber-600 hover:bg-amber-700 rounded-md whitespace-nowrap"
              >
                {rotatingKdbx ? 'Verschlüsselt…' : 'Jetzt rotieren'}
              </button>
              <button
                type="button"
                onClick={() => setConfirmRotateKdbx(false)}
                className="px-2.5 py-1.5 text-xs text-slate-600 dark:text-slate-400 hover:underline whitespace-nowrap"
              >
                Abbrechen
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmRotateKdbx(true)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white whitespace-nowrap shrink-0"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>KDBX4-Passwort neu generieren</span>
            </button>
          )}
        </div>
      </section>

      {/* WebDAV Connection Details + Verification */}
      <section className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <FolderSync className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  WebDAV-Freigabe (RFC 4918)
                </h3>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Unterstützt PROPFIND, GET, PUT, MOVE, LOCK und UNLOCK für bidirektionale KeePass-Synchronisation.
              </p>
            </div>
          </div>

          <div className="space-y-4">
            <div className="space-y-1">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                WebDAV-Datei-URL (direkt für KeePass-Clients)
              </span>
              <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                <code className="text-xs font-mono text-slate-900 dark:text-slate-100 truncate">
                  {creds.webdavFileUrl}
                </code>
                <button
                  type="button"
                  onClick={() => void copyText('dav-file', creds.webdavFileUrl)}
                  className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                  aria-label="WebDAV-Datei-URL kopieren"
                >
                  {copiedKey === 'dav-file' ? (
                    <Check className="w-4 h-4 text-emerald-600" />
                  ) : (
                    <Copy className="w-4 h-4" />
                  )}
                </button>
              </div>
            </div>

            <div className="grid sm:grid-cols-2 gap-4">
              <div className="space-y-1">
                <span className="text-xs font-medium text-slate-600 dark:text-slate-400">WebDAV-Benutzername</span>
                <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                  <code className="text-xs font-mono text-slate-900 dark:text-slate-100 truncate">
                    {creds.webdavUsername}
                  </code>
                  <button
                    type="button"
                    onClick={() => void copyText('dav-user', creds.webdavUsername)}
                    className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                    aria-label="WebDAV-Benutzername kopieren"
                  >
                    {copiedKey === 'dav-user' ? (
                      <Check className="w-4 h-4 text-emerald-600" />
                    ) : (
                      <Copy className="w-4 h-4" />
                    )}
                  </button>
                </div>
              </div>

              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                    WebDAV-App-Token (HTTP Basic)
                  </span>
                  <button
                    type="button"
                    onClick={handleRotateWebDavToken}
                    disabled={rotatingToken}
                    className="text-xs text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                  >
                    {rotatingToken ? 'Erneuert…' : 'Neu erzeugen'}
                  </button>
                </div>
                <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                  <code className="text-xs font-mono text-slate-900 dark:text-slate-100 truncate">
                    {showWebDavToken ? creds.webdavToken : 'trs_••••••••••••••••••••••••'}
                  </code>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => setShowWebDavToken((v) => !v)}
                      className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                      aria-label={showWebDavToken ? 'Token verbergen' : 'Token anzeigen'}
                    >
                      {showWebDavToken ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                    <button
                      type="button"
                      onClick={() => void copyText('dav-token', creds.webdavToken)}
                      className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                      aria-label="WebDAV-Token kopieren"
                    >
                      {copiedKey === 'dav-token' ? (
                        <Check className="w-4 h-4 text-emerald-600" />
                      ) : (
                        <Copy className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                </div>
              </div>
            </div>

            <div className="pt-2 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              <span>Dateigröße: {formatBytes(creds.vaultSizeBytes)}</span>
              <span>ETag: {creds.vaultEtag}</span>
              <span>
                Letzter WebDAV-Sync: {creds.lastWebDavSyncAt ? formatDateTime(creds.lastWebDavSyncAt) : 'Noch keiner'}
              </span>
            </div>
          </div>
        </div>

        {/* Live WebDAV & KDBX4 Integrity Test */}
        <div className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 flex flex-col justify-between gap-5">
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-blue-700 dark:text-blue-400" />
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Integritäts- & WebDAV-Prüfung
              </h3>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Überprüft die KDBX4-Dateisignatur auf dem Server, testet die Argon2id-Entschlüsselung mit
              Ihrem verwalteten Passwort und validiert das WebDAV-App-Token.
            </p>
          </div>

          {selfTest && (
            <div className="p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-2 text-xs">
              <div className="flex items-center gap-2 font-medium text-emerald-700 dark:text-emerald-400">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>KDBX4-Tresor & WebDAV-Authentifizierung erfolgreich geprüft</span>
              </div>
              <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 pt-1 font-mono tabular-nums text-slate-600 dark:text-slate-400">
                <div>
                  <dt className="text-slate-400">Signatur</dt>
                  <dd className="text-slate-900 dark:text-slate-100">KDBX {selfTest.kdbxVersion}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">KDF / Chiffre</dt>
                  <dd className="text-slate-900 dark:text-slate-100">
                    {selfTest.kdf} · {selfTest.cipher}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Einträge</dt>
                  <dd className="text-slate-900 dark:text-slate-100">{selfTest.entryCount}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Prüfdauer</dt>
                  <dd className="text-slate-900 dark:text-slate-100">{selfTest.durationMs} ms</dd>
                </div>
              </dl>
            </div>
          )}

          <button
            type="button"
            onClick={handleSelfTest}
            disabled={testing}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium text-slate-900 dark:text-slate-100 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-md transition-colors whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${testing ? 'animate-spin' : ''}`} />
            <span>{testing ? 'Prüfung läuft…' : 'KDBX4 & WebDAV jetzt testen'}</span>
          </button>
        </div>
      </section>

      {/* Client Setup Guides */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Einrichtung in KeePass-Clients
          </h3>

          <div className="inline-flex items-center p-1 bg-slate-200/70 dark:bg-slate-800 rounded-md">
            {(
              [
                ['keepassxc', 'KeePassXC'],
                ['keepassdx', 'KeePassDX'],
                ['strongbox', 'Strongbox'],
                ['curl', 'WebDAV / cURL'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setClientTab(id)}
                className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  clientTab === id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {clientTab === 'keepassxc' && (
          <ol className="list-decimal list-inside space-y-2 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
            <li>
              Verbinden Sie den WebDAV-Ordner <code className="font-mono">{creds.webdavBaseUrl}</code> im
              Dateimanager (Windows Netzlaufwerk, macOS Finder ⌘K oder Linux GNOME/davfs2) mit Benutzername{' '}
              <code className="font-mono">{creds.webdavUsername}</code> und Ihrem WebDAV-App-Token.
            </li>
            <li>
              Öffnen Sie in <strong>KeePassXC</strong> die Datei <code className="font-mono">vault.kdbx</code>{' '}
              aus dem gemounteten WebDAV-Verzeichnis.
            </li>
            <li>
              Fügen Sie das oben abgerufene automatisch generierte <strong>KDBX4-Datenbankpasswort</strong> ein.
              Änderungen in KeePassXC werden atomar über WebDAV zurückgespeichert und erscheinen direkt im
              Webinterface.
            </li>
          </ol>
        )}

        {clientTab === 'keepassdx' && (
          <ol className="list-decimal list-inside space-y-2 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
            <li>
              Installieren Sie auf Android <strong>KeePassDX</strong> und einen WebDAV-Document-Provider (z. B.
              DAVx⁵ oder Round Sync).
            </li>
            <li>
              Tragen Sie als WebDAV-Endpunkt <code className="font-mono">{creds.webdavBaseUrl}</code> mit
              Benutzername <code className="font-mono">{creds.webdavUsername}</code> und dem WebDAV-App-Token ein.
            </li>
            <li>
              Wählen Sie <code className="font-mono">vault.kdbx</code> in KeePassDX aus und entsperren Sie die
              Datenbank mit Ihrem KDBX4-Datenbankpasswort.
            </li>
          </ol>
        )}

        {clientTab === 'strongbox' && (
          <ol className="list-decimal list-inside space-y-2 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
            <li>
              Wählen Sie in <strong>Strongbox</strong> (iOS / macOS) oder <strong>KeePassium</strong> den Punkt{' '}
              <em>Datenbank hinzufügen → WebDAV</em>.
            </li>
            <li>
              Geben Sie die URL <code className="font-mono">{creds.webdavFileUrl}</code>, Benutzername{' '}
              <code className="font-mono">{creds.webdavUsername}</code> und Ihr WebDAV-App-Token ein.
            </li>
            <li>
              Entsperren Sie die KDBX4-Datei mit dem automatisch generierten KDBX4-Datenbankpasswort (optional
              Face ID / Touch ID aktivieren).
            </li>
          </ol>
        )}

        {clientTab === 'curl' && (
          <div className="space-y-2">
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Testen Sie den WebDAV-Endpunkt direkt über die Kommandozeile (ersetzen Sie{' '}
              <code className="font-mono">&lt;WEBDAV_TOKEN&gt;</code> mit Ihrem App-Token):
            </p>
            <pre className="p-3.5 text-xs font-mono bg-slate-950 text-slate-100 rounded-md overflow-x-auto leading-relaxed">
{`# WebDAV PROPFIND (Verzeichnis & ETag abrufen)
curl -X PROPFIND -H "Depth: 1" \\
  -u "${creds.webdavUsername}:<WEBDAV_TOKEN>" \\
  "${creds.webdavBaseUrl}"

# KDBX4-Datei herunterladen
curl -u "${creds.webdavUsername}:<WEBDAV_TOKEN>" \\
  -o "${creds.username}.kdbx" \\
  "${creds.webdavFileUrl}"`}
            </pre>
          </div>
        )}
      </section>
    </div>
  );
}
