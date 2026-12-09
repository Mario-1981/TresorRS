import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowRightLeft,
  CheckCircle2,
  Cloud,
  Database,
  Download,
  HardDrive,
  Lock,
  PlugZap,
  RefreshCw,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../api';
import { S3StorageTab } from './S3StorageTab';
import type {
  DatabaseEngine,
  DatabaseMigrationReport,
  DatabaseStatusDto,
  DatabaseTestResult,
  PublicUser,
  StorageStatusDto,
} from '../types';

interface DatabaseViewProps {
  currentUser: PublicUser;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTimestamp(iso: string): string {
  try {
    return new Intl.DateTimeFormat('de-DE', {
      dateStyle: 'short',
      timeStyle: 'medium',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function DatabaseView({ currentUser }: DatabaseViewProps) {
  const [activeTab, setActiveTab] = useState<'database' | 'storage'>('database');
  const [status, setStatus] = useState<DatabaseStatusDto | null>(null);
  const [storageStatus, setStorageStatus] = useState<StorageStatusDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [targetEngine, setTargetEngine] = useState<DatabaseEngine>('mariadb');
  const [sqliteFilename, setSqliteFilename] = useState('tresor-backup.db');
  const [mariaHost, setMariaHost] = useState('');
  const [mariaPort, setMariaPort] = useState('3306');
  const [mariaDatabase, setMariaDatabase] = useState('tresor_rs');
  const [mariaUser, setMariaUser] = useState('');
  const [mariaPassword, setMariaPassword] = useState('');
  const [mariaSsl, setMariaSsl] = useState(false);
  const [switchActive, setSwitchActive] = useState(true);

  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<DatabaseTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const [migrating, setMigrating] = useState(false);
  const [migrationReport, setMigrationReport] = useState<DatabaseMigrationReport | null>(null);
  const [migrationError, setMigrationError] = useState<string | null>(null);

  const [exportingEngine, setExportingEngine] = useState<DatabaseEngine | null>(null);

  const isAdmin = currentUser.role === 'admin';

  const loadStatus = useCallback(async () => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [data, storageData] = await Promise.all([
        api.getDatabaseStatus(),
        api.getStorageStatus(),
      ]);
      setStatus(data);
      setStorageStatus(storageData);
      setMariaHost((prev) => prev || data.mariadbHost);
      setMariaPort((prev) => (prev !== '3306' ? prev : String(data.mariadbPort || 3306)));
      setMariaDatabase((prev) => (prev !== 'tresor_rs' ? prev : data.mariadbDatabase || 'tresor_rs'));
      setMariaUser((prev) => prev || data.mariadbUser);
      setMariaSsl(data.mariadbSsl);
      setTargetEngine(data.activeEngine === 'sqlite' ? 'mariadb' : 'sqlite');
      if (data.activeEngine === 'mariadb') {
        setSqliteFilename('tresor.db');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status konnte nicht geladen werden');
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  if (!isAdmin) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 flex items-start gap-3">
        <ShieldAlert className="w-5 h-5 text-slate-500 dark:text-slate-400 shrink-0 mt-0.5" />
        <div className="space-y-1">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Administratorrechte erforderlich
          </h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Die Datenbankverwaltung und Migration zwischen SQLite und MariaDB stehen ausschließlich Administratoren zur Verfügung.
          </p>
        </div>
      </div>
    );
  }

  const buildPayload = () =>
    targetEngine === 'mariadb'
      ? {
          mariadb: {
            host: mariaHost.trim(),
            port: Number(mariaPort) || 3306,
            database: mariaDatabase.trim(),
            user: mariaUser.trim(),
            password: mariaPassword,
            ssl: mariaSsl,
          },
        }
      : {
          sqlitePath: sqliteFilename.trim() || 'tresor.db',
        };

  const handleTestConnection = async () => {
    setTesting(true);
    setTestResult(null);
    setTestError(null);
    try {
      const res = await api.testDatabaseConnection({
        engine: targetEngine,
        ...buildPayload(),
      });
      setTestResult(res);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'Verbindungstest fehlgeschlagen');
    } finally {
      setTesting(false);
    }
  };

  const handleMigrate = async (e: React.FormEvent) => {
    e.preventDefault();
    setMigrating(true);
    setMigrationReport(null);
    setMigrationError(null);
    try {
      const res = await api.migrateDatabase({
        targetEngine,
        ...buildPayload(),
        switchActive,
      });
      setMigrationReport(res.report);
      setStatus(res.status);
      setMariaPassword('');
    } catch (err) {
      setMigrationError(err instanceof Error ? err.message : 'Migration fehlgeschlagen');
    } finally {
      setMigrating(false);
    }
  };

  const handleExportSql = async (engine: DatabaseEngine) => {
    setExportingEngine(engine);
    setError(null);
    try {
      await api.downloadSqlMigration(engine);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SQL-Export fehlgeschlagen');
    } finally {
      setExportingEngine(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="font-display text-xl font-semibold text-slate-900 dark:text-white tracking-tight">
            Datenbank &amp; Tresor-Speicher
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Verwaltung der Metadaten-Datenbank (SQLite / MariaDB) sowie des Objektspeichers für alle KDBX4-Dateien &amp; WebDAV-Staging (Lokal / S3).
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadStatus()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Aktualisieren</span>
        </button>
      </div>

      {/* Section Sub-Tabs */}
      <div className="flex items-center gap-1 border-b border-slate-200 dark:border-slate-800 overflow-x-auto">
        <button
          type="button"
          onClick={() => setActiveTab('database')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
            activeTab === 'database'
              ? 'border-blue-700 dark:border-blue-400 text-blue-800 dark:text-blue-300'
              : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
          }`}
        >
          <Database className="w-3.5 h-3.5" />
          <span>Metadaten-Datenbank ({status?.activeEngine === 'mariadb' ? 'MariaDB' : 'SQLite'})</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('storage')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
            activeTab === 'storage'
              ? 'border-blue-700 dark:border-blue-400 text-blue-800 dark:text-blue-300'
              : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
          }`}
        >
          <Cloud className="w-3.5 h-3.5" />
          <span>Tresor-Speicher / S3 ({storageStatus?.activeBackend === 's3' ? 'S3 aktiv' : 'Lokal'})</span>
        </button>
      </div>

      {error && (
        <div className="p-3.5 text-xs text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
          {error}
        </div>
      )}

      {activeTab === 'storage' ? (
        <S3StorageTab status={storageStatus} loading={loading} onStatusChange={setStorageStatus} />
      ) : (
        <>
      {/* Active Database Overview */}
      {status && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-3 min-w-0">
              {status.activeEngine === 'sqlite' ? (
                <HardDrive className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" />
              ) : (
                <Server className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" />
              )}
              <div className="min-w-0">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Aktive Datenbank: {status.activeEngine === 'sqlite' ? 'SQLite (eingebettet)' : 'MariaDB / MySQL'}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 font-mono truncate">
                  {status.activeEngine === 'sqlite'
                    ? `${status.sqlitePath} · Journal: ${status.sqliteJournalMode.toUpperCase()} · ${formatBytes(status.sqliteFileSizeBytes)}`
                    : `${status.mariadbUser}@${status.mariadbHost}:${status.mariadbPort}/${status.mariadbDatabase}${status.mariadbSsl ? ' (TLS)' : ''}`}
                </p>
              </div>
            </div>
            <div className="text-xs font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
              {status.serverVersion} · Schema v{status.schemaVersion}
            </div>
          </div>

          {/* Unboxed KPI Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-6">
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Benutzerkonten</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                {status.tableCounts.users}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Gruppen</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                {status.tableCounts.groups}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Gruppenzuordnungen</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                {status.tableCounts.memberships}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Freigaben</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                {status.tableCounts.shares}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Systemeinstellungen</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                {status.tableCounts.settings}
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-start gap-2.5 text-xs text-slate-600 dark:text-slate-400">
            <Lock className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
            <p>
              <span className="font-medium text-slate-800 dark:text-slate-200">Strikte Datentrennung:</span>{' '}
              Die SQL-Datenbank verwaltet ausschließlich Benutzerkonten, Gruppen, SSO-Regeln und Tresor-Metadaten. Alle verschlüsselten Passwörter, Dateianhänge, SSH-Schlüssel und Passkeys verbleiben in den einzelnen <span className="font-mono">.kdbx</span>-Dateien unter{' '}
              <span className="font-mono">
                {storageStatus?.activeBackend === 's3'
                  ? `s3://${storageStatus.s3Bucket}/${storageStatus.s3Prefix}${storageStatus.s3ObfuscateKeys ? 'blobs/' : 'vaults/'}`
                  : `${storageStatus?.localVaultsDir || 'data/vaults'}/`}
              </span>
              {storageStatus?.activeBackend === 's3' && storageStatus.s3EncryptObjects
                ? ' (zusätzlich AES-256-GCM-verschlüsselt)'
                : ''}
              .
            </p>
          </div>
        </section>
      )}

      {/* Live Migration Form & Offline SQL Export */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section className="lg:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <ArrowRightLeft className="w-4 h-4 text-blue-700 dark:text-blue-400" />
              <span>Ziel-Datenbank konfigurieren & live migrieren</span>
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Überträgt alle Tabellen in einer einzelnen Transaktion, prüft die exakte Zeilenanzahl und schaltet auf Wunsch direkt ohne Neustart um.
            </p>
          </div>

          {/* Target Engine Selector */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => {
                setTargetEngine('mariadb');
                setTestResult(null);
                setTestError(null);
                setMigrationError(null);
              }}
              className={`p-3.5 text-left rounded-md border transition-colors ${
                targetEngine === 'mariadb'
                  ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/30'
                  : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50'
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
                <Server className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                <span>MariaDB / MySQL Server</span>
              </div>
              <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-400">
                Für Multi-Node-Deployments, zentrale Backups und externe Datenbank-Cluster (InnoDB, UTF8MB4).
              </p>
            </button>

            <button
              type="button"
              onClick={() => {
                setTargetEngine('sqlite');
                setTestResult(null);
                setTestError(null);
                setMigrationError(null);
              }}
              className={`p-3.5 text-left rounded-md border transition-colors ${
                targetEngine === 'sqlite'
                  ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/30'
                  : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50'
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
                <HardDrive className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                <span>SQLite 3 (lokale Datei)</span>
              </div>
              <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-400">
                Wartungsfreie Einzeldatei im WAL-Modus für Einzelserver, Container oder Rückmigration von MariaDB.
              </p>
            </button>
          </div>

          <form onSubmit={(e) => void handleMigrate(e)} className="space-y-4">
            {targetEngine === 'mariadb' ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label htmlFor="mariadb-host" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Host / IP-Adresse
                  </label>
                  <input
                    id="mariadb-host"
                    type="text"
                    required
                    value={mariaHost}
                    onChange={(e) => setMariaHost(e.target.value)}
                    placeholder="db.intern.example"
                    className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="mariadb-port" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Port
                  </label>
                  <input
                    id="mariadb-port"
                    type="number"
                    min={1}
                    max={65535}
                    required
                    value={mariaPort}
                    onChange={(e) => setMariaPort(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono tabular-nums bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="mariadb-db" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Datenbankname
                  </label>
                  <input
                    id="mariadb-db"
                    type="text"
                    required
                    value={mariaDatabase}
                    onChange={(e) => setMariaDatabase(e.target.value)}
                    placeholder="tresor_rs"
                    className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="mariadb-user" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Benutzername
                  </label>
                  <input
                    id="mariadb-user"
                    type="text"
                    required
                    value={mariaUser}
                    onChange={(e) => setMariaUser(e.target.value)}
                    placeholder="tresor_app"
                    className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div className="space-y-1.5 sm:col-span-2">
                  <label htmlFor="mariadb-pw" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Passwort {status?.mariadbHasPassword ? '(leer lassen, um gespeichertes Passwort beizubehalten)' : ''}
                  </label>
                  <input
                    id="mariadb-pw"
                    type="password"
                    autoComplete="new-password"
                    value={mariaPassword}
                    onChange={(e) => setMariaPassword(e.target.value)}
                    placeholder={status?.mariadbHasPassword ? '••••••••••••' : 'Datenbank-Passwort'}
                    className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <label className="sm:col-span-2 flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={mariaSsl}
                    onChange={(e) => setMariaSsl(e.target.checked)}
                    className="rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                  />
                  <span>TLS/SSL-Verbindung erzwingen (empfohlen für externe MariaDB-Server)</span>
                </label>
              </div>
            ) : (
              <div className="space-y-1.5">
                <label htmlFor="sqlite-file" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Ziel-Dateiname im <span className="font-mono">data/</span>-Verzeichnis
                </label>
                <input
                  id="sqlite-file"
                  type="text"
                  required
                  value={sqliteFilename}
                  onChange={(e) => setSqliteFilename(e.target.value)}
                  placeholder="tresor.db"
                  className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Wird sicher innerhalb von <span className="font-mono">data/</span> abgelegt (z. B. <span className="font-mono">tresor.db</span> bei Rückmigration von MariaDB oder <span className="font-mono">tresor-archiv.db</span> für eine lokale SQLite-Kopie).
                </p>
              </div>
            )}

            <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={switchActive}
                onChange={(e) => setSwitchActive(e.target.checked)}
                className="rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
              />
              <span>Nach bestandener Integritätsprüfung sofort auf die Ziel-Datenbank umschalten</span>
            </label>

            {testResult && (
              <div className="p-3 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>
                  Verbindung erfolgreich ({testResult.serverVersion}) zu{' '}
                  <span className="font-mono">{testResult.targetLabel}</span> in{' '}
                  <span className="font-mono tabular-nums">{testResult.latencyMs} ms</span>.
                </span>
              </div>
            )}

            {testError && (
              <div className="p-3 text-xs text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                Verbindungstest fehlgeschlagen: {testError}
              </div>
            )}

            {migrationReport && (
              <div className="p-3.5 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md space-y-1">
                <div className="font-semibold flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>
                    Migration erfolgreich abgeschlossen ({migrationReport.sourceEngine.toUpperCase()} →{' '}
                    {migrationReport.targetEngine.toUpperCase()})
                  </span>
                </div>
                <div className="font-mono tabular-nums text-[11px]">
                  {migrationReport.usersMigrated} Benutzer · {migrationReport.groupsMigrated} Gruppen ·{' '}
                  {migrationReport.membershipsMigrated} Zuordnungen · {migrationReport.sharesMigrated ?? 0} Freigaben ·{' '}
                  {migrationReport.settingsMigrated} Einstellungen · {migrationReport.durationMs} ms · Integritätsprüfung bestanden
                </div>
              </div>
            )}

            {migrationError && (
              <div className="p-3 text-xs text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                {migrationError}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-3 pt-2">
              <button
                type="button"
                onClick={() => void handleTestConnection()}
                disabled={testing || migrating}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <PlugZap className="w-3.5 h-3.5" />
                <span>{testing ? 'Teste Verbindung…' : 'Verbindung testen'}</span>
              </button>

              <button
                type="submit"
                disabled={migrating || testing}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <ArrowRightLeft className="w-3.5 h-3.5" />
                <span>
                  {migrating
                    ? 'Migration läuft…'
                    : switchActive
                      ? 'Live-Migration starten & umschalten'
                      : 'Datenbank-Kopie erstellen'}
                </span>
              </button>
            </div>
          </form>
        </section>

        {/* Offline SQL Migration Script Export */}
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 flex flex-col justify-between space-y-5">
          <div className="space-y-4">
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <Database className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                <span>Offline SQL-Skripte</span>
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Exportiert das vollständige Schema samt aller Datensätze als transaktionales SQL-Skript für den direkten Import per CLI (<span className="font-mono">mariadb &lt; datei.sql</span> oder <span className="font-mono">sqlite3</span>).
              </p>
            </div>

            <div className="space-y-2.5">
              <button
                type="button"
                onClick={() => void handleExportSql('mariadb')}
                disabled={exportingEngine !== null}
                className="w-full inline-flex items-center justify-between gap-2 px-3.5 py-2.5 text-xs font-medium text-slate-800 dark:text-slate-100 bg-slate-50 dark:bg-slate-800/70 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-md transition-colors"
              >
                <span>MariaDB-Migrationsskript (.sql)</span>
                <Download className="w-3.5 h-3.5 shrink-0 text-blue-700 dark:text-blue-400" />
              </button>

              <button
                type="button"
                onClick={() => void handleExportSql('sqlite')}
                disabled={exportingEngine !== null}
                className="w-full inline-flex items-center justify-between gap-2 px-3.5 py-2.5 text-xs font-medium text-slate-800 dark:text-slate-100 bg-slate-50 dark:bg-slate-800/70 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-md transition-colors"
              >
                <span>SQLite-Migrationsskript (.sql)</span>
                <Download className="w-3.5 h-3.5 shrink-0 text-blue-700 dark:text-blue-400" />
              </button>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-[11px] text-slate-500 dark:text-slate-400">
            <div className="font-medium text-slate-700 dark:text-slate-300">Umgebungsvariablen (Deployment)</div>
            <pre className="p-2.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded text-[11px] font-mono overflow-x-auto text-slate-700 dark:text-slate-300">
{`DB_TYPE=mariadb
MARIADB_HOST=db.intern.example
MARIADB_PORT=3306
MARIADB_DATABASE=tresor_rs
MARIADB_USER=tresor_app
MARIADB_SSL=true`}
            </pre>
          </div>
        </section>
      </div>

      {/* Migration Audit Log */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">Migrationsprotokoll</h2>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {status?.migrations.length || 0} Einträge
          </span>
        </div>

        {!status || status.migrations.length === 0 ? (
          <div className="px-6 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
            Noch keine Datenbank-Migrationen protokolliert.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-6">Richtung</th>
                  <th className="py-2.5 px-4">Übertragene Datensätze</th>
                  <th className="py-2.5 px-4">Zusammenfassung</th>
                  <th className="py-2.5 px-6 text-right">Zeitpunkt</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {status.migrations.map((m) => (
                  <tr key={m.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-6 font-mono font-medium text-slate-900 dark:text-white whitespace-nowrap">
                      {m.sourceEngine.toUpperCase()} → {m.targetEngine.toUpperCase()}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {m.usersMigrated} Ben. · {m.groupsMigrated} Grp. · {m.membershipsMigrated} Zuord.
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-400">{m.summary}</td>
                    <td className="py-3 px-6 font-mono tabular-nums text-slate-500 dark:text-slate-400 text-right whitespace-nowrap">
                      {formatTimestamp(m.migratedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
        </>
      )}
    </div>
  );
}
