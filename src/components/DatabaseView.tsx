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
  ShieldCheck,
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

  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<DatabaseTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const [syncing, setSyncing] = useState(false);
  const [syncReport, setSyncReport] = useState<DatabaseMigrationReport | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);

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
            Die Datenbank-Synchronisation und Tresor-Speicherverwaltung stehen ausschließlich Administratoren zur Verfügung.
          </p>
        </div>
      </div>
    );
  }

  const targetEngine: DatabaseEngine = status?.syncTargetEngine ?? (status?.activeEngine === 'sqlite' ? 'mariadb' : 'sqlite');

  const handleTestSyncTarget = async () => {
    setTesting(true);
    setTestResult(null);
    setTestError(null);
    try {
      const res = await api.testDatabaseConnection({ engine: targetEngine });
      setTestResult(res);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'Verbindungstest fehlgeschlagen');
    } finally {
      setTesting(false);
    }
  };

  const handleSyncDatabase = async () => {
    setSyncing(true);
    setSyncReport(null);
    setSyncError(null);
    try {
      const res = await api.migrateDatabase({ targetEngine });
      setSyncReport(res.report);
      setStatus(res.status);
    } catch (err) {
      setSyncError(err instanceof Error ? err.message : 'Datenbank-Synchronisation fehlgeschlagen');
    } finally {
      setSyncing(false);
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

  const storageTabLabel =
    storageStatus?.activeBackend === 's3'
      ? 'S3 aktiv'
      : storageStatus?.activeBackend === 'webdav'
        ? 'WebDAV aktiv'
        : 'Lokal';

  const activeVaultLocation =
    storageStatus?.activeBackend === 's3'
      ? `s3://${storageStatus.s3Bucket}/${storageStatus.s3Prefix}${storageStatus.s3ObfuscateKeys ? 'blobs/' : 'vaults/'}`
      : storageStatus?.activeBackend === 'webdav'
        ? `${storageStatus.webdavUrl}/${storageStatus.webdavPrefix}${storageStatus.webdavObfuscateKeys ? 'blobs/' : 'vaults/'}`
        : `${storageStatus?.localVaultsDir || 'data/vaults'}/`;

  const activeRemoteEncrypted =
    (storageStatus?.activeBackend === 's3' && storageStatus.s3EncryptObjects) ||
    (storageStatus?.activeBackend === 'webdav' && storageStatus.webdavEncryptObjects);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="font-display text-xl font-semibold text-slate-900 dark:text-white tracking-tight">
            Datenbank &amp; Tresor-Speicher
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Status &amp; Synchronisation der über Umgebungsvariablen konfigurierten Metadaten-Datenbank sowie Verwaltung des Tresor-Speichers (S3 / WebDAV / Lokal).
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

      {/* Stateless Container Indicator */}
      {status?.statelessMode && (
        <div className="p-3.5 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md flex items-start gap-2.5">
          <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="space-y-0.5">
            <div className="font-semibold">
              Zustandsloser Container-Betrieb aktiv (MariaDB + {storageStatus?.activeBackend === 'webdav' ? 'WebDAV' : 'S3'})
            </div>
            <p className="text-[11px] opacity-90">
              Alle Metadaten, Sitzungen und Speichereinstellungen liegen in MariaDB; alle KDBX4-Tresore und WebDAV-Staging-Dateien liegen im Remote-Speicher. Es ist kein lokales Docker-Volume erforderlich.
            </p>
          </div>
        </div>
      )}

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
          <span>Datenbank &amp; Sync ({status?.activeEngine === 'mariadb' ? 'MariaDB' : 'SQLite'})</span>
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
          <span>Tresor-Speicher / S3 &amp; WebDAV ({storageTabLabel})</span>
        </button>
      </div>

      {error && (
        <div className="p-3.5 text-xs text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
          {error}
        </div>
      )}

      {activeTab === 'storage' ? (
        <S3StorageTab
          status={storageStatus}
          loading={loading}
          onStatusChange={(next) => {
            setStorageStatus(next);
            void loadStatus();
          }}
        />
      ) : (
        <>
          {/* Active Database Overview (Read-Only, Configured via ENV) */}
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
                  DB_TYPE={status.activeEngine} · {status.serverVersion} · Schema v{status.schemaVersion}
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
                  <span className="font-medium text-slate-800 dark:text-slate-200">Konfiguration über Umgebungsvariablen:</span>{' '}
                  Datenbanktyp (<span className="font-mono">DB_TYPE</span>) und Zugangsdaten werden ausschließlich über die Container-Umgebung verwaltet und nicht lokal im Dateisystem abgelegt. Alle verschlüsselten <span className="font-mono">.kdbx</span>-Tresore liegen unter{' '}
                  <span className="font-mono">{activeVaultLocation}</span>
                  {activeRemoteEncrypted ? ' (zusätzlich AES-256-GCM-verschlüsselt)' : ''}.
                </p>
              </div>
            </section>
          )}

          {/* Database Sync (Env-Only) & Offline SQL Export */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <section className="lg:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
              <div className="space-y-1">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                  <ArrowRightLeft className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                  <span>Datenbank-Synchronisation ({status?.activeEngine === 'mariadb' ? 'MariaDB → SQLite' : 'SQLite → MariaDB'})</span>
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Synchronisiert alle Tabellen (Benutzer, Gruppen, Freigaben, SSO- &amp; Speichereinstellungen) in einer einzelnen Transaktion mit Zeilenprüfung in die über Umgebungsvariablen hinterlegte Ziel-Datenbank.
                </p>
              </div>

              {status && (
                <div className="p-4 bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 rounded-md space-y-2.5 text-xs">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">Quelle (aktiv über DB_TYPE)</div>
                      <div className="mt-0.5 font-mono font-medium text-slate-900 dark:text-white truncate">
                        {status.activeEngine.toUpperCase()} ·{' '}
                        {status.activeEngine === 'sqlite'
                          ? status.sqlitePath
                          : `${status.mariadbHost}:${status.mariadbPort}/${status.mariadbDatabase}`}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">Sync-Ziel (aus Umgebungsvariablen)</div>
                      <div className="mt-0.5 font-mono font-medium text-slate-900 dark:text-white truncate">
                        {targetEngine.toUpperCase()} · {status.syncTargetLabel}
                      </div>
                    </div>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 pt-1 border-t border-slate-200 dark:border-slate-800">
                    Nach dem Sync bleibt die aktuelle Engine unverändert aktiv. Um dauerhaft umzuschalten, ändern Sie{' '}
                    <span className="font-mono text-slate-700 dark:text-slate-300">DB_TYPE={targetEngine}</span> in der Container-Umgebung und starten den Container neu.
                  </p>
                </div>
              )}

              {status && !status.syncTargetConfigured && (
                <div className="p-3.5 text-xs text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 rounded-md space-y-1">
                  <div className="font-medium">Ziel-Datenbank noch nicht über Umgebungsvariablen konfiguriert</div>
                  <p className="text-[11px]">
                    Setzen Sie <span className="font-mono">MARIADB_HOST</span>, <span className="font-mono">MARIADB_USER</span>,{' '}
                    <span className="font-mono">MARIADB_PASSWORD</span> und <span className="font-mono">MARIADB_DATABASE</span> im Container, um die Synchronisation nach MariaDB zu aktivieren.
                  </p>
                </div>
              )}

              {testResult && (
                <div className="p-3 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>
                    Verbindung zum Sync-Ziel erfolgreich ({testResult.serverVersion}) an{' '}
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

              {syncReport && (
                <div className="p-3.5 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md space-y-1">
                  <div className="font-semibold flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>
                      Datenbank-Sync erfolgreich abgeschlossen ({syncReport.sourceEngine.toUpperCase()} →{' '}
                      {syncReport.targetEngine.toUpperCase()})
                    </span>
                  </div>
                  <div className="font-mono tabular-nums text-[11px]">
                    {syncReport.usersMigrated} Benutzer · {syncReport.groupsMigrated} Gruppen ·{' '}
                    {syncReport.membershipsMigrated} Zuordnungen · {syncReport.sharesMigrated ?? 0} Freigaben ·{' '}
                    {syncReport.settingsMigrated} Einstellungen · {syncReport.durationMs} ms · Integritätsprüfung bestanden
                  </div>
                </div>
              )}

              {syncError && (
                <div className="p-3 text-xs text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                  {syncError}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => void handleTestSyncTarget()}
                  disabled={testing || syncing || !status?.syncTargetConfigured}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <PlugZap className="w-3.5 h-3.5" />
                  <span>{testing ? 'Prüfe Ziel…' : 'Sync-Ziel testen'}</span>
                </button>

                <button
                  type="button"
                  onClick={() => void handleSyncDatabase()}
                  disabled={syncing || testing || !status?.syncTargetConfigured}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <ArrowRightLeft className="w-3.5 h-3.5" />
                  <span>
                    {syncing
                      ? 'Synchronisiere…'
                      : `Jetzt nach ${targetEngine === 'mariadb' ? 'MariaDB' : 'SQLite'} synchronisieren`}
                  </span>
                </button>
              </div>
            </section>

            {/* Offline SQL Export & ENV Reference */}
            <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 flex flex-col justify-between space-y-5">
              <div className="space-y-4">
                <div className="space-y-1">
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                    <Database className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                    <span>Offline SQL-Skripte</span>
                  </h2>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Exportiert das vollständige Schema samt aller Datensätze als transaktionales SQL-Skript (<span className="font-mono">mariadb &lt; datei.sql</span> oder <span className="font-mono">sqlite3</span>).
                  </p>
                </div>

                <div className="space-y-2.5">
                  <button
                    type="button"
                    onClick={() => void handleExportSql('mariadb')}
                    disabled={exportingEngine !== null}
                    className="w-full inline-flex items-center justify-between gap-2 px-3.5 py-2.5 text-xs font-medium text-slate-800 dark:text-slate-100 bg-slate-50 dark:bg-slate-800/70 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-md transition-colors"
                  >
                    <span>MariaDB-Exportskript (.sql)</span>
                    <Download className="w-3.5 h-3.5 shrink-0 text-blue-700 dark:text-blue-400" />
                  </button>

                  <button
                    type="button"
                    onClick={() => void handleExportSql('sqlite')}
                    disabled={exportingEngine !== null}
                    className="w-full inline-flex items-center justify-between gap-2 px-3.5 py-2.5 text-xs font-medium text-slate-800 dark:text-slate-100 bg-slate-50 dark:bg-slate-800/70 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-md transition-colors"
                  >
                    <span>SQLite-Exportskript (.sql)</span>
                    <Download className="w-3.5 h-3.5 shrink-0 text-blue-700 dark:text-blue-400" />
                  </button>
                </div>
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-[11px] text-slate-500 dark:text-slate-400">
                <div className="font-medium text-slate-700 dark:text-slate-300">Umgebungsvariablen (Container)</div>
                <pre className="p-2.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded text-[11px] font-mono overflow-x-auto text-slate-700 dark:text-slate-300">
{`DB_TYPE=mariadb
MARIADB_HOST=mariadb
MARIADB_PORT=3306
MARIADB_DATABASE=tresor_rs
MARIADB_USER=tresor
MARIADB_PASSWORD=<passwort>
MARIADB_SSL=true`}
                </pre>
              </div>
            </section>
          </div>

          {/* Sync Audit Log */}
          <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">Sync- &amp; Migrationsprotokoll</h2>
              <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {status?.migrations.length || 0} Einträge
              </span>
            </div>

            {!status || status.migrations.length === 0 ? (
              <div className="px-6 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
                Noch keine Datenbank-Synchronisationen protokolliert.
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
