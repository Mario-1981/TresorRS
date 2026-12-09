import React, { useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  Eye,
  EyeOff,
  FileKey2,
  FileSpreadsheet,
  FolderTree,
  KeyRound,
  Lock,
  Upload,
  X,
} from 'lucide-react';
import { api } from '../api';
import type {
  ImportDuplicateMode,
  ImportFolderMode,
  ImportFormatHint,
  VaultFolder,
  VaultImportPreview,
  VaultImportResult,
} from '../types';
import { formatBytes } from '../utils/password';

interface ImportVaultModalProps {
  folders: VaultFolder[];
  onClose: () => void;
  onImported: (result: VaultImportResult) => void;
}

const MAX_KDBX_BYTES = 20 * 1024 * 1024;
const MAX_TEXT_BYTES = 10 * 1024 * 1024;
const MAX_KEYFILE_BYTES = 512 * 1024;

const FORMAT_OPTIONS: Array<{ value: ImportFormatHint; label: string }> = [
  { value: 'auto', label: 'Automatisch erkennen (empfohlen)' },
  { value: 'kdbx', label: 'KeePass / KeePassXC (.kdbx 3.1 / 4.x)' },
  { value: 'bitwarden_json', label: 'Bitwarden / Vaultwarden (.json)' },
  { value: 'bitwarden_csv', label: 'Bitwarden / Vaultwarden (.csv)' },
  { value: 'onepassword_csv', label: '1Password (.csv)' },
  { value: 'keepass_csv', label: 'KeePassXC / KeePass 2 (.csv)' },
  { value: 'browser_csv', label: 'Browser: Chrome, Edge, Firefox, Safari (.csv)' },
  { value: 'lastpass_csv', label: 'LastPass (.csv)' },
  { value: 'generic_csv', label: 'Anderer Passwortmanager (Generisches CSV)' },
];

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const idx = result.indexOf(',');
      resolve(idx >= 0 ? result.slice(idx + 1) : result);
    };
    reader.onerror = () => reject(new Error('Datei konnte nicht gelesen werden'));
    reader.readAsDataURL(file);
  });
}

export function ImportVaultModal({ folders, onClose, onImported }: ImportVaultModalProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const keyFileInputRef = useRef<HTMLInputElement>(null);

  const [step, setStep] = useState<'select' | 'preview'>('select');
  const [selectedFile, setSelectedFile] = useState<{
    name: string;
    size: number;
    base64: string;
  } | null>(null);
  const [formatHint, setFormatHint] = useState<ImportFormatHint>('auto');
  const [kdbxPassword, setKdbxPassword] = useState('');
  const [showKdbxPassword, setShowKdbxPassword] = useState(false);
  const [keyFile, setKeyFile] = useState<{ name: string; size: number; base64: string } | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const [preview, setPreview] = useState<VaultImportPreview | null>(null);
  const [folderMode, setFolderMode] = useState<ImportFolderMode>('preserve');
  const [targetFolderChoice, setTargetFolderChoice] = useState<string>('__new__');
  const [newFolderName, setNewFolderName] = useState('Importiert');
  const [duplicateMode, setDuplicateMode] = useState<ImportDuplicateMode>('skip');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isKdbxSelected =
    formatHint === 'kdbx' || Boolean(selectedFile?.name.toLowerCase().endsWith('.kdbx'));

  async function handlePickedFile(file: File) {
    setError(null);
    const lower = file.name.toLowerCase();
    const looksKdbx = lower.endsWith('.kdbx') || formatHint === 'kdbx';
    const maxBytes = looksKdbx ? MAX_KDBX_BYTES : MAX_TEXT_BYTES;
    if (file.size === 0) {
      setError('Die ausgewählte Datei ist leer.');
      return;
    }
    if (file.size > maxBytes) {
      setError(
        looksKdbx
          ? 'KDBX-Datei darf maximal 20 MB groß sein.'
          : 'Import-Datei darf maximal 10 MB groß sein.'
      );
      return;
    }

    try {
      const base64 = await readFileAsBase64(file);
      setSelectedFile({ name: file.name, size: file.size, base64 });
      if (lower.endsWith('.kdbx')) {
        setFormatHint('kdbx');
        setNewFolderName('KeePass-Import');
      } else if (lower.endsWith('.json')) {
        setFormatHint('bitwarden_json');
        setNewFolderName('Bitwarden-Import');
      } else {
        setFormatHint('auto');
        setNewFolderName('Importiert');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Datei konnte nicht gelesen werden');
    }
  }

  async function handlePickedKeyFile(file: File) {
    setError(null);
    if (file.size === 0 || file.size > MAX_KEYFILE_BYTES) {
      setError('Schlüsseldatei muss zwischen 1 Byte und 512 KB groß sein.');
      return;
    }
    try {
      const base64 = await readFileAsBase64(file);
      setKeyFile({ name: file.name, size: file.size, base64 });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Schlüsseldatei konnte nicht gelesen werden');
    }
  }

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedFile) {
      setError('Bitte wählen Sie zuerst eine Import-Datei (.kdbx, .json oder .csv) aus.');
      return;
    }
    if (isKdbxSelected && !kdbxPassword && !keyFile) {
      setError('Bitte geben Sie das Master-Passwort oder eine Schlüsseldatei (.key/.keyx) für die KDBX-Datenbank an.');
      return;
    }

    setBusy(true);
    setError(null);
    try {
      const result = await api.previewVaultImport({
        filename: selectedFile.name,
        contentBase64: selectedFile.base64,
        formatHint,
        kdbxPassword: isKdbxSelected ? kdbxPassword : undefined,
        keyFileBase64: isKdbxSelected && keyFile ? keyFile.base64 : undefined,
      });
      setPreview(result);
      setStep('preview');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Import-Datei konnte nicht analysiert werden');
    } finally {
      setBusy(false);
    }
  }

  async function handleExecuteImport() {
    if (!selectedFile || !preview) return;
    if (folderMode === 'single' && targetFolderChoice === '__new__' && !newFolderName.trim()) {
      setError('Bitte geben Sie einen Namen für den Zielordner an.');
      return;
    }

    setBusy(true);
    setError(null);
    try {
      const res = await api.executeVaultImport({
        filename: selectedFile.name,
        contentBase64: selectedFile.base64,
        formatHint,
        kdbxPassword: isKdbxSelected ? kdbxPassword : undefined,
        keyFileBase64: isKdbxSelected && keyFile ? keyFile.base64 : undefined,
        folderMode,
        targetFolderId:
          folderMode === 'single' && targetFolderChoice !== '__new__'
            ? targetFolderChoice
            : undefined,
        newFolderName:
          folderMode === 'single' && targetFolderChoice === '__new__'
            ? newFolderName.trim()
            : undefined,
        duplicateMode,
      });
      onImported(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Import in den Tresor fehlgeschlagen');
    } finally {
      setBusy(false);
    }
  }

  const effectiveImportCount = preview
    ? duplicateMode === 'skip'
      ? preview.newEntriesCount
      : preview.totalEntries
    : 0;

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-[1px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="import-vault-title"
    >
      <div className="w-full max-w-3xl max-h-[90vh] flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg shadow-xl overflow-hidden">
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4 shrink-0">
          <div className="min-w-0">
            <h2
              id="import-vault-title"
              className="text-base font-semibold text-slate-900 dark:text-white truncate"
            >
              Passwörter &amp; KeePass-Tresore importieren
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {step === 'select'
                ? 'Schritt 1 von 2 · Datei auswählen (.kdbx, Bitwarden, 1Password, Browser- oder KeePass-CSV)'
                : `Schritt 2 von 2 · Vorschau prüfen und in Ihren KDBX4-Tresor schreiben`}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={busy}
            className="p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 rounded-md"
            aria-label="Dialog schließen"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {error && (
            <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {step === 'select' ? (
            <form id="import-analyze-form" onSubmit={handleAnalyze} className="space-y-5">
              {/* Dropzone */}
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Import-Datei (.kdbx, .json, .csv)
                </label>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".kdbx,.json,.csv,text/csv,application/json,application/octet-stream"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) void handlePickedFile(f);
                    e.target.value = '';
                  }}
                />
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragActive(true);
                  }}
                  onDragLeave={() => setDragActive(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDragActive(false);
                    const f = e.dataTransfer.files?.[0];
                    if (f) void handlePickedFile(f);
                  }}
                  onClick={() => fileInputRef.current?.click()}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      fileInputRef.current?.click();
                    }
                  }}
                  className={`p-6 border border-dashed rounded-lg text-center cursor-pointer transition-colors ${
                    dragActive
                      ? 'border-blue-600 bg-blue-50/70 dark:bg-blue-950/30'
                      : 'border-slate-300 dark:border-slate-700 hover:border-blue-500 dark:hover:border-blue-500 bg-slate-50/70 dark:bg-slate-950/50'
                  }`}
                >
                  {selectedFile ? (
                    <div className="flex flex-col sm:flex-row items-center justify-between gap-3 text-left">
                      <div className="flex items-center gap-3 min-w-0">
                        {isKdbxSelected ? (
                          <Lock className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" />
                        ) : (
                          <FileSpreadsheet className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" />
                        )}
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                            {selectedFile.name}
                          </p>
                          <p className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                            {formatBytes(selectedFile.size)}
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          setSelectedFile(null);
                          setKeyFile(null);
                          setKdbxPassword('');
                          setPreview(null);
                        }}
                        className="px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap shrink-0"
                      >
                        Andere Datei wählen
                      </button>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <Upload className="w-6 h-6 text-slate-400 mx-auto" />
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                        Datei hierher ziehen oder zum Auswählen klicken
                      </p>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        KeePass / KeePassXC (.kdbx bis 20 MB) · Bitwarden (.json / .csv) · 1Password, LastPass, Chrome,
                        Firefox, Edge, Safari (.csv bis 10 MB)
                      </p>
                    </div>
                  )}
                </div>
              </div>

              {/* Format selector */}
              <div>
                <label
                  htmlFor="import-format-select"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Quellformat
                </label>
                <select
                  id="import-format-select"
                  value={formatHint}
                  onChange={(e) => setFormatHint(e.target.value as ImportFormatHint)}
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                >
                  {FORMAT_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              {/* KDBX Decryption Credentials (only when .kdbx is selected) */}
              {isKdbxSelected && (
                <div className="p-4 bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 rounded-md space-y-4">
                  <div className="flex items-start gap-2.5">
                    <KeyRound className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0 mt-0.5" />
                    <div className="text-xs text-slate-600 dark:text-slate-300">
                      <p className="font-medium text-slate-900 dark:text-slate-100">
                        KeePass-Datenbank entschlüsseln (KDBX 3.1 &amp; 4.x)
                      </p>
                      <p className="mt-0.5 text-slate-500 dark:text-slate-400">
                        Ordner, Zusatzfelder, 2FA/TOTP, Anhänge, SSH-Keys (KeeAgent) und Passkeys werden vollständig
                        übernommen. Die Quelldatei und ihr Passwort werden ausschließlich im Arbeitsspeicher verarbeitet
                        und nicht gespeichert.
                      </p>
                    </div>
                  </div>

                  <div className="grid sm:grid-cols-2 gap-4">
                    <div>
                      <label
                        htmlFor="kdbx-master-password"
                        className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                      >
                        Master-Passwort der KDBX-Datei
                      </label>
                      <div className="relative">
                        <input
                          id="kdbx-master-password"
                          type={showKdbxPassword ? 'text' : 'password'}
                          value={kdbxPassword}
                          onChange={(e) => setKdbxPassword(e.target.value)}
                          placeholder="Master-Passwort eingeben"
                          autoComplete="off"
                          className="w-full pl-3 pr-9 py-2 text-sm font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        />
                        <button
                          type="button"
                          onClick={() => setShowKdbxPassword((v) => !v)}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                          aria-label={showKdbxPassword ? 'Passwort verbergen' : 'Passwort anzeigen'}
                        >
                          {showKdbxPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                        </button>
                      </div>
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Schlüsseldatei (optional, .key / .keyx)
                      </label>
                      <input
                        ref={keyFileInputRef}
                        type="file"
                        accept=".key,.keyx,*/*"
                        className="hidden"
                        onChange={(e) => {
                          const f = e.target.files?.[0];
                          if (f) void handlePickedKeyFile(f);
                          e.target.value = '';
                        }}
                      />
                      {keyFile ? (
                        <div className="flex items-center justify-between gap-2 px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md">
                          <span className="truncate font-mono text-slate-800 dark:text-slate-200">
                            {keyFile.name}
                          </span>
                          <button
                            type="button"
                            onClick={() => setKeyFile(null)}
                            className="text-slate-500 hover:text-red-600 dark:hover:text-red-400 shrink-0"
                          >
                            Entfernen
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => keyFileInputRef.current?.click()}
                          className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap"
                        >
                          <FileKey2 className="w-3.5 h-3.5" />
                          <span>Schlüsseldatei auswählen</span>
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </form>
          ) : (
            preview && (
              <div className="space-y-5">
                {/* Detected Format + Unboxed KPI Strip */}
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="text-slate-500 dark:text-slate-400">
                      Erkanntes Format:{' '}
                      <strong className="font-semibold text-slate-900 dark:text-slate-100">
                        {preview.detectedFormatLabel}
                      </strong>
                    </span>
                    <span className="font-mono text-slate-500 dark:text-slate-400 truncate max-w-xs">
                      {selectedFile?.name}
                    </span>
                  </div>

                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 py-3 border-y border-slate-200 dark:border-slate-800">
                    <div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">Gefunden</p>
                      <p className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                        {preview.totalEntries}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">Neue Einträge</p>
                      <p className="text-lg font-semibold font-mono tabular-nums text-emerald-700 dark:text-emerald-400">
                        {preview.newEntriesCount}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">Duplikate</p>
                      <p className="text-lg font-semibold font-mono tabular-nums text-amber-700 dark:text-amber-400">
                        {preview.duplicateCount}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">Ordner</p>
                      <p className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                        {preview.folderCount}
                      </p>
                    </div>
                  </div>

                  {(preview.totpCount > 0 ||
                    preview.customFieldEntryCount > 0 ||
                    preview.attachmentCount > 0 ||
                    preview.sshKeyCount > 0 ||
                    preview.passkeyCount > 0) && (
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-300 font-mono tabular-nums">
                      {preview.totpCount > 0 && <span>2FA/TOTP: {preview.totpCount}</span>}
                      {preview.customFieldEntryCount > 0 && (
                        <span>Zusatzfelder: {preview.customFieldEntryCount}</span>
                      )}
                      {preview.attachmentCount > 0 && <span>Anhänge: {preview.attachmentCount}</span>}
                      {preview.sshKeyCount > 0 && <span>SSH-Keys: {preview.sshKeyCount}</span>}
                      {preview.passkeyCount > 0 && <span>Passkeys: {preview.passkeyCount}</span>}
                    </div>
                  )}
                </div>

                {/* Warnings */}
                {preview.warnings.length > 0 && (
                  <div className="p-3 text-xs text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 rounded-md space-y-1">
                    {preview.warnings.map((w, idx) => (
                      <p key={idx}>{w}</p>
                    ))}
                  </div>
                )}

                {/* Import Options */}
                <div className="grid sm:grid-cols-2 gap-4">
                  <div className="p-3.5 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-md space-y-3">
                    <div className="flex items-center gap-1.5 text-xs font-medium text-slate-900 dark:text-slate-100">
                      <FolderTree className="w-3.5 h-3.5 text-slate-500" />
                      <span>Ordner-Zuordnung</span>
                    </div>
                    <div className="space-y-2 text-xs">
                      <label className="flex items-start gap-2 cursor-pointer">
                        <input
                          type="radio"
                          name="folderMode"
                          checked={folderMode === 'preserve'}
                          onChange={() => setFolderMode('preserve')}
                          className="mt-0.5 accent-blue-700"
                        />
                        <span className="text-slate-700 dark:text-slate-300">
                          <strong className="font-medium text-slate-900 dark:text-slate-100">
                            Original-Ordner übernehmen
                          </strong>
                          <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                            Fehlende Ordner werden automatisch im Tresor angelegt.
                          </span>
                        </span>
                      </label>
                      <label className="flex items-start gap-2 cursor-pointer">
                        <input
                          type="radio"
                          name="folderMode"
                          checked={folderMode === 'single'}
                          onChange={() => setFolderMode('single')}
                          className="mt-0.5 accent-blue-700"
                        />
                        <span className="text-slate-700 dark:text-slate-300">
                          <strong className="font-medium text-slate-900 dark:text-slate-100">
                            Alle in einen Zielordner
                          </strong>
                        </span>
                      </label>
                    </div>

                    {folderMode === 'single' && (
                      <div className="space-y-2 pt-1">
                        <select
                          value={targetFolderChoice}
                          onChange={(e) => setTargetFolderChoice(e.target.value)}
                          className="w-full px-2.5 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        >
                          <option value="__new__">+ Neuen Ordner erstellen</option>
                          {folders.map((f) => (
                            <option key={f.id} value={f.id}>
                              {f.path}
                            </option>
                          ))}
                        </select>
                        {targetFolderChoice === '__new__' && (
                          <input
                            type="text"
                            value={newFolderName}
                            onChange={(e) => setNewFolderName(e.target.value)}
                            placeholder="Name des Zielordners"
                            maxLength={64}
                            className="w-full px-2.5 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                          />
                        )}
                      </div>
                    )}
                  </div>

                  <div className="p-3.5 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-md space-y-3">
                    <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                      Duplikat-Behandlung
                    </div>
                    <div className="space-y-2 text-xs">
                      <label className="flex items-start gap-2 cursor-pointer">
                        <input
                          type="radio"
                          name="duplicateMode"
                          checked={duplicateMode === 'skip'}
                          onChange={() => setDuplicateMode('skip')}
                          className="mt-0.5 accent-blue-700"
                        />
                        <span className="text-slate-700 dark:text-slate-300">
                          <strong className="font-medium text-slate-900 dark:text-slate-100">
                            Duplikate überspringen (empfohlen)
                          </strong>
                          <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                            Einträge mit identischem Titel, Benutzername und URL werden nicht doppelt angelegt.
                          </span>
                        </span>
                      </label>
                      <label className="flex items-start gap-2 cursor-pointer">
                        <input
                          type="radio"
                          name="duplicateMode"
                          checked={duplicateMode === 'import_all'}
                          onChange={() => setDuplicateMode('import_all')}
                          className="mt-0.5 accent-blue-700"
                        />
                        <span className="text-slate-700 dark:text-slate-300">
                          <strong className="font-medium text-slate-900 dark:text-slate-100">
                            Alle Einträge importieren
                          </strong>
                          <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                            Auch bereits vorhandene Einträge werden zusätzlich angelegt.
                          </span>
                        </span>
                      </label>
                    </div>
                  </div>
                </div>

                {/* Preview Table */}
                <div>
                  <div className="flex items-center justify-between mb-2">
                    <h3 className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      Vorschau{' '}
                      {preview.totalEntries > preview.sampleEntries.length
                        ? `(erste ${preview.sampleEntries.length} von ${preview.totalEntries} Einträgen)`
                        : `(${preview.sampleEntries.length} Einträge)`}
                    </h3>
                  </div>

                  <div className="border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
                    <div className="max-h-60 overflow-y-auto">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead className="bg-slate-50 dark:bg-slate-950 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800 sticky top-0">
                          <tr>
                            <th className="py-2 px-3 font-medium">Titel</th>
                            <th className="py-2 px-3 font-medium">Benutzername</th>
                            <th className="py-2 px-3 font-medium">Ordner</th>
                            <th className="py-2 px-3 font-medium">Merkmale</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                          {preview.sampleEntries.map((item, idx) => {
                            const traits: string[] = [];
                            if (item.hasTotp) traits.push('2FA');
                            if (item.customFieldCount > 0) traits.push(`${item.customFieldCount} Felder`);
                            if (item.attachmentCount > 0) traits.push(`${item.attachmentCount} Anh.`);
                            if (item.hasSshKey) traits.push('SSH');
                            if (item.hasPasskey) traits.push('Passkey');

                            return (
                              <tr
                                key={`${item.title}-${idx}`}
                                className={
                                  item.isDuplicate && duplicateMode === 'skip'
                                    ? 'bg-slate-50/70 dark:bg-slate-950/40 text-slate-400 dark:text-slate-500'
                                    : 'bg-white dark:bg-slate-900'
                                }
                              >
                                <td className="py-2 px-3 font-medium text-slate-900 dark:text-slate-100 max-w-[180px] truncate">
                                  {item.title}
                                </td>
                                <td className="py-2 px-3 font-mono text-slate-600 dark:text-slate-300 max-w-[160px] truncate">
                                  {item.username || '—'}
                                </td>
                                <td className="py-2 px-3 text-slate-600 dark:text-slate-400 max-w-[140px] truncate">
                                  {folderMode === 'preserve'
                                    ? item.folder
                                    : targetFolderChoice === '__new__'
                                      ? newFolderName.trim() || 'Importiert'
                                      : folders.find((f) => f.id === targetFolderChoice)?.path || 'Zielordner'}
                                </td>
                                <td className="py-2 px-3 font-mono text-[11px] whitespace-nowrap">
                                  {item.isDuplicate ? (
                                    <span className="text-amber-700 dark:text-amber-400">
                                      {duplicateMode === 'skip' ? 'Duplikat (überspr.)' : 'Duplikat'}
                                    </span>
                                  ) : traits.length > 0 ? (
                                    <span className="text-slate-600 dark:text-slate-300">
                                      {traits.join(' · ')}
                                    </span>
                                  ) : (
                                    <span className="text-slate-400">Standard</span>
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              </div>
            )
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 flex items-center justify-between gap-3 shrink-0">
          {step === 'select' ? (
            <>
              <button
                type="button"
                onClick={onClose}
                disabled={busy}
                className="px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                form="import-analyze-form"
                disabled={busy || !selectedFile}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap"
              >
                <span>{busy ? 'Analysiere Datei…' : 'Vorschau analysieren'}</span>
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={() => {
                  setStep('select');
                  setError(null);
                }}
                disabled={busy}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Zurück</span>
              </button>
              <button
                type="button"
                onClick={() => void handleExecuteImport()}
                disabled={busy || effectiveImportCount === 0}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap"
              >
                <Check className="w-3.5 h-3.5" />
                <span>
                  {busy
                    ? 'Schreibe in KDBX4-Tresor…'
                    : `${effectiveImportCount} ${
                        effectiveImportCount === 1 ? 'Eintrag' : 'Einträge'
                      } in Tresor importieren`}
                </span>
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
