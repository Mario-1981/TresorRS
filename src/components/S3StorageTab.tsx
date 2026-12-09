import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRightLeft,
  CheckCircle2,
  Cloud,
  Eye,
  EyeOff,
  HardDrive,
  Lock,
  PlugZap,
  Save,
  Trash2,
} from 'lucide-react';
import { api } from '../api';
import type {
  StorageBackendType,
  StorageMigrationReport,
  StorageStatusDto,
  StorageTestResult,
} from '../types';

interface S3StorageTabProps {
  status: StorageStatusDto | null;
  loading: boolean;
  onStatusChange: (status: StorageStatusDto) => void;
}

interface S3Preset {
  id: string;
  label: string;
  endpoint: string;
  region: string;
  forcePathStyle: boolean;
}

const S3_PRESETS: S3Preset[] = [
  {
    id: 'minio',
    label: 'MinIO / Self-Hosted',
    endpoint: 'http://minio:9000',
    region: 'us-east-1',
    forcePathStyle: true,
  },
  {
    id: 'hetzner',
    label: 'Hetzner Object Storage',
    endpoint: 'https://fsn1.your-objectstorage.com',
    region: 'fsn1',
    forcePathStyle: true,
  },
  {
    id: 'aws',
    label: 'AWS S3',
    endpoint: 'https://s3.eu-central-1.amazonaws.com',
    region: 'eu-central-1',
    forcePathStyle: false,
  },
  {
    id: 'r2',
    label: 'Cloudflare R2',
    endpoint: 'https://<account-id>.r2.cloudflarestorage.com',
    region: 'auto',
    forcePathStyle: true,
  },
  {
    id: 'garage',
    label: 'Garage / Ceph RGW',
    endpoint: 'https://s3.intern.local',
    region: 'garage',
    forcePathStyle: true,
  },
];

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

export function S3StorageTab({ status, loading, onStatusChange }: S3StorageTabProps) {
  const [targetBackend, setTargetBackend] = useState<StorageBackendType>('s3');
  const [endpoint, setEndpoint] = useState('');
  const [region, setRegion] = useState('eu-central-1');
  const [bucket, setBucket] = useState('');
  const [prefix, setPrefix] = useState('tresor/');
  const [accessKeyId, setAccessKeyId] = useState('');
  const [secretAccessKey, setSecretAccessKey] = useState('');
  const [showSecret, setShowSecret] = useState(false);
  const [forcePathStyle, setForcePathStyle] = useState(true);
  const [encryptObjects, setEncryptObjects] = useState(false);
  const [obfuscateKeys, setObfuscateKeys] = useState(false);
  const [switchActive, setSwitchActive] = useState(true);
  const [deleteSource, setDeleteSource] = useState(false);
  const [initializedForm, setInitializedForm] = useState(false);

  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<StorageTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const [saving, setSaving] = useState(false);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  const [migrating, setMigrating] = useState(false);
  const [migrationReport, setMigrationReport] = useState<StorageMigrationReport | null>(null);
  const [migrationError, setMigrationError] = useState<string | null>(null);

  useEffect(() => {
    if (!status || initializedForm) return;
    setEndpoint(status.s3Endpoint || '');
    setRegion(status.s3Region || 'eu-central-1');
    setBucket(status.s3Bucket || '');
    setPrefix(status.s3Prefix || '');
    setAccessKeyId(status.s3AccessKeyId || '');
    setForcePathStyle(status.s3ForcePathStyle);
    setEncryptObjects(status.s3EncryptObjects);
    setObfuscateKeys(status.s3ObfuscateKeys);
    setTargetBackend(status.activeBackend === 'local' ? 's3' : 'local');
    setInitializedForm(true);
  }, [status, initializedForm]);

  const clearFeedback = useCallback(() => {
    setTestResult(null);
    setTestError(null);
    setSaveNotice(null);
    setSaveError(null);
    setMigrationError(null);
  }, []);

  const buildS3Payload = () => ({
    endpoint: endpoint.trim(),
    region: region.trim() || 'eu-central-1',
    bucket: bucket.trim(),
    prefix: prefix.trim(),
    accessKeyId: accessKeyId.trim(),
    ...(secretAccessKey.trim() ? { secretAccessKey: secretAccessKey.trim() } : {}),
    forcePathStyle,
    encryptObjects,
    obfuscateKeys,
  });

  const applyPreset = (preset: S3Preset) => {
    setTargetBackend('s3');
    setEndpoint(preset.endpoint);
    setRegion(preset.region);
    setForcePathStyle(preset.forcePathStyle);
    clearFeedback();
  };

  const handleTestConnection = async () => {
    setTesting(true);
    clearFeedback();
    try {
      const res = await api.testStorageConnection({
        backend: targetBackend,
        ...(targetBackend === 's3' ? { s3: buildS3Payload() } : {}),
      });
      setTestResult(res);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'Verbindungstest fehlgeschlagen');
    } finally {
      setTesting(false);
    }
  };

  const handleSaveConfig = async () => {
    setSaving(true);
    clearFeedback();
    try {
      const updated = await api.updateStorageConfig({
        s3: buildS3Payload(),
      });
      onStatusChange(updated);
      setSecretAccessKey('');
      setSaveNotice('S3-Zugangsdaten wurden AES-256-GCM-verschlüsselt gespeichert.');
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : 'Speichern fehlgeschlagen');
    } finally {
      setSaving(false);
    }
  };

  const handleClearDbSecret = async () => {
    setSaving(true);
    clearFeedback();
    try {
      const updated = await api.updateStorageConfig({
        clearSecretAccessKey: true,
      });
      onStatusChange(updated);
      setSecretAccessKey('');
      setSaveNotice('Der in der Datenbank gespeicherte S3 Secret Access Key wurde entfernt.');
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : 'Entfernen fehlgeschlagen');
    } finally {
      setSaving(false);
    }
  };

  const handleMigrate = async (e: React.FormEvent) => {
    e.preventDefault();
    setMigrating(true);
    setMigrationReport(null);
    clearFeedback();
    try {
      const res = await api.migrateStorage({
        targetBackend,
        ...(targetBackend === 's3' ? { s3: buildS3Payload() } : {}),
        switchActive,
        deleteSource: switchActive && deleteSource,
      });
      setMigrationReport(res.report);
      onStatusChange(res.status);
      setSecretAccessKey('');
    } catch (err) {
      setMigrationError(err instanceof Error ? err.message : 'Speicher-Migration fehlgeschlagen');
    } finally {
      setMigrating(false);
    }
  };

  const secretSourceLabel =
    status?.s3SecretSource === 'env'
      ? 'Umgebungsvariable'
      : status?.s3SecretSource === 'database'
        ? 'AES-256-GCM (DB)'
        : 'Nicht gesetzt';

  const normalizedPreviewPrefix = prefix.trim().replace(/^\/+/, '').replace(/\/+$/, '');
  const keyPrefixDisplay = normalizedPreviewPrefix ? `${normalizedPreviewPrefix}/` : '';

  return (
    <div className="space-y-6">
      {status?.s3FallbackWarning && (
        <div className="p-3.5 text-xs text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 rounded-md flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{status.s3FallbackWarning}</span>
        </div>
      )}

      {/* Active Vault Storage Overview */}
      {status && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-3 min-w-0">
              {status.activeBackend === 's3' ? (
                <Cloud className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" />
              ) : (
                <HardDrive className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" />
              )}
              <div className="min-w-0">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Aktiver Tresor-Speicher:{' '}
                  {status.activeBackend === 's3' ? 'S3-kompatibler Objektspeicher' : 'Lokales Dateisystem'}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 font-mono truncate">
                  {status.activeBackend === 's3'
                    ? `s3://${status.s3Bucket}/${status.s3Prefix} · ${status.s3Endpoint} (${status.s3Region})`
                    : `${status.localVaultsDir}/ · Lokales Volume`}
                </p>
              </div>
            </div>
            <div className="text-xs font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
              {status.activeBackend === 's3'
                ? [
                    'AWS SigV4',
                    status.s3ForcePathStyle ? 'Path-Style' : 'Virtual-Host',
                    status.s3EncryptObjects ? 'AES-256-GCM' : null,
                    status.s3ObfuscateKeys ? 'Neutrale IDs' : null,
                  ]
                    .filter(Boolean)
                    .join(' · ')
                : 'Atomares Rename · Mode 0600'}
            </div>
          </div>

          {/* Unboxed KPI Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-6">
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Aktive KDBX4-Tresore</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                {status.activeObjectCount}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Aktive Tresorgröße</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                {formatBytes(status.activeTotalBytes)}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Lokale KDBX4-Dateien</div>
              <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                {status.localObjectCount}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">S3 Secret Access Key</div>
              <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-white pt-1.5">
                {secretSourceLabel}
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-start gap-2.5 text-xs text-slate-600 dark:text-slate-400">
            <Lock className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
            <p>
              <span className="font-medium text-slate-800 dark:text-slate-200">Vollständiger Datei-Speicher auf S3:</span>{' '}
              Sämtliche Dateien außerhalb der SQL-Datenbank — alle verschlüsselten <span className="font-mono">.kdbx</span>-Benutzertresore sowie temporäre WebDAV-Staging-Dateien für KeePassXC / KeePass 2 — werden über den aktiven Speicher gelesen und geschrieben. In Kombination mit MariaDB ist der Container damit vollständig zustandslos (stateless) betreibbar.
            </p>
          </div>
        </section>
      )}

      {/* S3 Configuration & Live Bidirectional Migration */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section className="lg:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <ArrowRightLeft className="w-4 h-4 text-blue-700 dark:text-blue-400" />
              <span>Ziel-Speicher konfigurieren & KDBX4-Tresore migrieren</span>
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Überträgt alle Benutzer-Tresordateien mit anschließender SHA-256-Rückleseprüfung und schaltet im laufenden Betrieb auf S3 oder zurück auf das lokale Dateisystem um.
            </p>
          </div>

          {/* Target Backend Selector */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => {
                setTargetBackend('s3');
                clearFeedback();
              }}
              className={`p-3.5 text-left rounded-md border transition-colors ${
                targetBackend === 's3'
                  ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/30'
                  : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50'
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
                <Cloud className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                <span>S3-kompatibler Objektspeicher</span>
              </div>
              <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-400">
                AWS S3, MinIO, Hetzner Object Storage, Cloudflare R2, Garage, Ceph RGW, Backblaze B2 oder Wasabi (SigV4).
              </p>
            </button>

            <button
              type="button"
              onClick={() => {
                setTargetBackend('local');
                clearFeedback();
              }}
              className={`p-3.5 text-left rounded-md border transition-colors ${
                targetBackend === 'local'
                  ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/30'
                  : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50'
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
                <HardDrive className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                <span>Lokales Dateisystem</span>
              </div>
              <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-400">
                Speichert KDBX4-Dateien und WebDAV-Staging im lokalen Volume (<span className="font-mono">data/vaults/</span>) — auch für Rückmigration von S3.
              </p>
            </button>
          </div>

          <form onSubmit={(e) => void handleMigrate(e)} className="space-y-4">
            {targetBackend === 's3' ? (
              <>
                {/* Provider Presets */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    Anbieter-Vorlage (füllt Endpoint, Region und Path-Style vor)
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {S3_PRESETS.map((preset) => (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => applyPreset(preset)}
                        className="px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-800/80 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded transition-colors whitespace-nowrap"
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div className="space-y-1.5 sm:col-span-2">
                    <label htmlFor="s3-endpoint" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      S3-Endpoint-URL
                    </label>
                    <input
                      id="s3-endpoint"
                      type="url"
                      value={endpoint}
                      onChange={(e) => setEndpoint(e.target.value)}
                      placeholder="https://fsn1.your-objectstorage.com oder http://minio:9000"
                      className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      Bei leerem Feld wird automatisch der Standard-AWS-Endpoint für die gewählte Region verwendet.
                    </p>
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="s3-bucket" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Bucket-Name
                    </label>
                    <input
                      id="s3-bucket"
                      type="text"
                      required
                      value={bucket}
                      onChange={(e) => setBucket(e.target.value)}
                      placeholder="tresor-vaults"
                      className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="s3-region" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Region
                    </label>
                    <input
                      id="s3-region"
                      type="text"
                      required
                      value={region}
                      onChange={(e) => setRegion(e.target.value)}
                      placeholder="eu-central-1"
                      className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="s3-prefix" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Objekt-Präfix (optional)
                    </label>
                    <input
                      id="s3-prefix"
                      type="text"
                      value={prefix}
                      onChange={(e) => setPrefix(e.target.value)}
                      placeholder="tresor/"
                      className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="s3-access-key" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Access Key ID
                    </label>
                    <input
                      id="s3-access-key"
                      type="text"
                      required
                      value={accessKeyId}
                      onChange={(e) => setAccessKeyId(e.target.value)}
                      placeholder="AKIA..."
                      className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>

                  <div className="space-y-1.5 sm:col-span-2">
                    <div className="flex items-center justify-between gap-2">
                      <label htmlFor="s3-secret-key" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Secret Access Key{' '}
                        {status?.s3SecretConfigured
                          ? '(leer lassen, um aktuellen Schlüssel beizubehalten)'
                          : ''}
                      </label>
                      {status?.s3SecretStoredInDb && status.activeBackend !== 's3' && (
                        <button
                          type="button"
                          onClick={() => void handleClearDbSecret()}
                          disabled={saving || migrating}
                          className="inline-flex items-center gap-1 text-[11px] text-red-700 dark:text-red-400 hover:underline whitespace-nowrap"
                        >
                          <Trash2 className="w-3 h-3" />
                          <span>Gespeicherten Schlüssel löschen</span>
                        </button>
                      )}
                    </div>
                    <div className="relative">
                      <input
                        id="s3-secret-key"
                        type={showSecret ? 'text' : 'password'}
                        autoComplete="new-password"
                        value={secretAccessKey}
                        onChange={(e) => setSecretAccessKey(e.target.value)}
                        placeholder={status?.s3SecretConfigured ? '••••••••••••••••••••••••' : 'S3 Secret Access Key'}
                        className="w-full pl-3 pr-9 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                      <button
                        type="button"
                        onClick={() => setShowSecret((v) => !v)}
                        aria-label={showSecret ? 'Schlüssel verbergen' : 'Schlüssel anzeigen'}
                        className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                      >
                        {showSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      {status?.s3SecretSource === 'env'
                        ? 'Hinweis: Die Server-Umgebungsvariable S3_SECRET_ACCESS_KEY ist gesetzt und hat Vorrang vor einem gespeicherten Schlüssel.'
                        : 'Wird AES-256-GCM-verschlüsselt über VAULT_ENCRYPTION_KEY in der Datenbank abgelegt und niemals im Klartext ausgeliefert.'}
                    </p>
                  </div>

                  <label className="sm:col-span-2 flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={forcePathStyle}
                      onChange={(e) => setForcePathStyle(e.target.checked)}
                      className="rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                    />
                    <span>
                      Path-Style-URLs erzwingen (<span className="font-mono">endpoint/bucket/key</span> — empfohlen für MinIO, Hetzner, R2, Garage &amp; Ceph)
                    </span>
                  </label>

                  {/* Optional S3 Envelope Encryption & Filename/Key Obfuscation */}
                  <div className="sm:col-span-2 p-4 bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 rounded-md space-y-3">
                    <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
                      <Lock className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400 shrink-0" />
                      <span>Datenschutz &amp; Hüllen-Verschlüsselung im S3-Bucket (optional)</span>
                    </div>

                    <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={encryptObjects}
                        onChange={(e) => {
                          setEncryptObjects(e.target.checked);
                          clearFeedback();
                        }}
                        className="mt-0.5 rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                      />
                      <span className="space-y-0.5">
                        <span className="block font-medium text-slate-900 dark:text-slate-100">
                          S3-Objekte zusätzlich mit AES-256-GCM verschlüsseln
                        </span>
                        <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                          Verschlüsselt jede Tresor- und WebDAV-Staging-Datei vor dem Upload mit einem aus{' '}
                          <span className="font-mono">VAULT_ENCRYPTION_KEY</span> abgeleiteten Schlüssel (HKDF-SHA256 + AAD). Im Bucket sind weder KDBX4-Header noch Dateisignaturen sichtbar.
                        </span>
                      </span>
                    </label>

                    <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={obfuscateKeys}
                        onChange={(e) => {
                          setObfuscateKeys(e.target.checked);
                          clearFeedback();
                        }}
                        className="mt-0.5 rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                      />
                      <span className="space-y-0.5">
                        <span className="block font-medium text-slate-900 dark:text-slate-100">
                          Dateinamen &amp; Pfade verschleiern (HMAC-SHA256)
                        </span>
                        <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                          Speichert Objekte unter neutralen 64-Zeichen-IDs ohne <span className="font-mono">.kdbx</span>-Endung und mit <span className="font-mono">application/octet-stream</span>, sodass im Bucket nicht erkennbar ist, dass es sich um KeePass-Tresore handelt.
                        </span>
                      </span>
                    </label>

                    {(encryptObjects || obfuscateKeys) && status && !status.persistenceConfigured && (
                      <div className="p-2.5 text-[11px] text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 rounded">
                        Wichtig: Setzen Sie <span className="font-mono">VAULT_ENCRYPTION_KEY</span> fest im Container, bevor Sie diese Optionen produktiv nutzen — ohne festen Schlüssel sind verschlüsselte/verschleierte S3-Objekte nach einem Neustart nicht mehr auffindbar oder entschlüsselbar.
                      </div>
                    )}
                  </div>
                </div>
              </>
            ) : (
              <div className="p-3.5 text-xs text-slate-600 dark:text-slate-300 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-md space-y-1">
                <div className="font-medium text-slate-900 dark:text-white">
                  Zielverzeichnis: <span className="font-mono">{status?.localVaultsDir || 'data/vaults'}/</span>
                </div>
                <p>
                  Alle KDBX4-Dateien werden aus dem aktiven S3-Bucket lokal heruntergeladen, per SHA-256 verifiziert und atomar mit Dateiberechtigung <span className="font-mono">0600</span> geschrieben.
                </p>
              </div>
            )}

            <div className="space-y-2 pt-1">
              <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={switchActive}
                  onChange={(e) => {
                    setSwitchActive(e.target.checked);
                    if (!e.target.checked) setDeleteSource(false);
                  }}
                  className="rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                />
                <span>Nach bestandener SHA-256-Prüfung sofort auf den Zielspeicher umschalten</span>
              </label>

              {switchActive && (
                <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={deleteSource}
                    onChange={(e) => setDeleteSource(e.target.checked)}
                    className="rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                  />
                  <span>Alte Tresordateien nach erfolgreicher Prüfung aus dem Quellspeicher entfernen (sonst als Backup behalten)</span>
                </label>
              )}
            </div>

            {testResult && (
              <div className="p-3 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>
                  Verbindung &amp; Schreib-/Lesetest (PUT/GET/DELETE) erfolgreich für{' '}
                  <span className="font-mono">{testResult.endpointLabel}</span> in{' '}
                  <span className="font-mono tabular-nums">{testResult.latencyMs} ms</span> ({testResult.objectCount}{' '}
                  vorhandene Tresore).
                </span>
              </div>
            )}

            {testError && (
              <div className="p-3 text-xs text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                Verbindungstest fehlgeschlagen: {testError}
              </div>
            )}

            {saveNotice && (
              <div className="p-3 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>{saveNotice}</span>
              </div>
            )}

            {saveError && (
              <div className="p-3 text-xs text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                {saveError}
              </div>
            )}

            {migrationReport && (
              <div className="p-3.5 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md space-y-1">
                <div className="font-semibold flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>
                    Speicher-Migration erfolgreich abgeschlossen ({migrationReport.sourceBackend.toUpperCase()} →{' '}
                    {migrationReport.targetBackend.toUpperCase()})
                  </span>
                </div>
                <div className="font-mono tabular-nums text-[11px]">
                  {migrationReport.vaultsMigrated} Tresore übertragen · {formatBytes(migrationReport.bytesTransferred)} ·{' '}
                  {migrationReport.durationMs} ms · SHA-256 verifiziert
                  {migrationReport.switchedActive ? ' · Live umgeschaltet' : ' · Nur Kopie'}
                  {migrationReport.deletedSource ? ' · Quellspeicher bereinigt' : ''}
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
                disabled={testing || migrating || saving || loading}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <PlugZap className="w-3.5 h-3.5" />
                <span>{testing ? 'Prüfe S3…' : 'Verbindung & Schreibrecht testen'}</span>
              </button>

              {targetBackend === 's3' && (
                <button
                  type="button"
                  onClick={() => void handleSaveConfig()}
                  disabled={saving || migrating || testing || loading}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>{saving ? 'Speichert…' : 'Nur Zugangsdaten speichern'}</span>
                </button>
              )}

              <button
                type="submit"
                disabled={migrating || testing || saving || loading}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <ArrowRightLeft className="w-3.5 h-3.5" />
                <span>
                  {migrating
                    ? 'Übertrage Tresore…'
                    : switchActive
                      ? 'Live-Migration starten & umschalten'
                      : 'Tresor-Kopie erstellen'}
                </span>
              </button>
            </div>
          </form>
        </section>

        {/* Bucket Key Layout & Environment Variables Reference */}
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 flex flex-col justify-between space-y-5">
          <div className="space-y-4">
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <Cloud className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                <span>Objektstruktur im Bucket</span>
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Alle Dateien außerhalb der SQL-Datenbank werden sauber getrennt unter dem konfigurierten Präfix abgelegt:
              </p>
            </div>

            <div className="space-y-2 text-[11px]">
              <div className="p-2.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded space-y-1">
                <div className="font-mono text-slate-900 dark:text-slate-100 break-all">
                  {obfuscateKeys
                    ? `${keyPrefixDisplay}blobs/<hmac-sha256>`
                    : `${keyPrefixDisplay}vaults/<userId>.kdbx`}
                </div>
                <div className="text-slate-500 dark:text-slate-400">
                  {encryptObjects
                    ? 'AES-256-GCM-verschlüsselte Blobs (ohne KDBX-Header, application/octet-stream)'
                    : obfuscateKeys
                      ? 'KDBX4-Tresore unter neutraler ID ohne Dateierweiterung (application/octet-stream)'
                      : 'Verschlüsselte KDBX4-Dateien (inkl. Anhänge, SSH-Keys & Passkeys)'}
                </div>
              </div>
              <div className="p-2.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded space-y-1">
                <div className="font-mono text-slate-900 dark:text-slate-100 break-all">
                  {obfuscateKeys
                    ? `${keyPrefixDisplay}tmp/<hmac-sha256>`
                    : `${keyPrefixDisplay}webdav-staging/<userId>/*`}
                </div>
                <div className="text-slate-500 dark:text-slate-400">
                  {encryptObjects
                    ? 'AES-256-GCM-verschlüsselte WebDAV-Zwischendateien für KeePassXC / KeePass 2'
                    : 'Atomare WebDAV-Zwischendateien für KeePassXC / KeePass 2 Sync'}
                </div>
              </div>
            </div>

            {status && !status.persistenceConfigured && (
              <div className="p-3 text-[11px] text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 rounded-md">
                Für dauerhafte Verschlüsselung des S3 Secret Access Key sowie optionaler S3-Verschlüsselung über Neustarts hinweg setzen Sie{' '}
                <span className="font-mono">VAULT_ENCRYPTION_KEY</span> im Container.
              </div>
            )}
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-[11px] text-slate-500 dark:text-slate-400">
            <div className="font-medium text-slate-700 dark:text-slate-300">Umgebungsvariablen (Deployment)</div>
            <pre className="p-2.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded text-[11px] font-mono overflow-x-auto text-slate-700 dark:text-slate-300">
{`STORAGE_TYPE=s3
S3_ENDPOINT=${endpoint.trim() || 'https://fsn1.your-objectstorage.com'}
S3_REGION=${region.trim() || 'eu-central-1'}
S3_BUCKET=${bucket.trim() || 'tresor-vaults'}
S3_PREFIX=${keyPrefixDisplay || 'tresor/'}
S3_ACCESS_KEY_ID=<access-key>
S3_SECRET_ACCESS_KEY=<secret-key>
S3_FORCE_PATH_STYLE=${forcePathStyle ? 'true' : 'false'}
S3_ENCRYPT_OBJECTS=${encryptObjects ? 'true' : 'false'}
S3_OBFUSCATE_KEYS=${obfuscateKeys ? 'true' : 'false'}`}
            </pre>
          </div>
        </section>
      </div>

      {/* Storage Migration Audit Log */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">Speicher-Migrationsprotokoll</h2>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {status?.migrations.length || 0} Einträge
          </span>
        </div>

        {!status || status.migrations.length === 0 ? (
          <div className="px-6 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
            Noch keine Speicher-Migrationen zwischen lokalem Dateisystem und S3 protokolliert.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-6">Richtung</th>
                  <th className="py-2.5 px-4">Übertragene Tresore</th>
                  <th className="py-2.5 px-4">Zusammenfassung</th>
                  <th className="py-2.5 px-6 text-right">Zeitpunkt</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {status.migrations.map((m) => (
                  <tr key={m.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-6 font-mono font-medium text-slate-900 dark:text-white whitespace-nowrap">
                      {m.sourceBackend.toUpperCase()} → {m.targetBackend.toUpperCase()}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {m.vaultsMigrated} KDBX · {formatBytes(m.bytesTransferred)}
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
    </div>
  );
}
