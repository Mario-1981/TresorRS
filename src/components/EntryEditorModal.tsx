import React, { useRef, useState } from 'react';
import {
  FileKey2,
  Fingerprint,
  History,
  Paperclip,
  Plus,
  RefreshCw,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { api } from '../api';
import type {
  VaultAutoTypeItem,
  VaultCustomField,
  VaultEntry,
  VaultEntryUpsertPayload,
  VaultFolder,
  VaultPayload,
} from '../types';
import {
  evaluatePasswordStrength,
  formatBytes,
  generateSecurePassword,
} from '../utils/password';
import { EntryHistoryPanel } from './EntryHistoryPanel';

type EditorTab = 'general' | 'properties' | 'attachments' | 'ssh' | 'passkey' | 'advanced' | 'history';

interface PendingAttachment {
  name: string;
  sizeBytes: number;
  contentBase64: string;
  protected: boolean;
}

interface EntryEditorModalProps {
  folders: VaultFolder[];
  defaultFolderId: string;
  editingEntry: VaultEntry | null;
  onClose: () => void;
  onSaved: (entryId: string, vault: VaultPayload) => void;
  onHistoryUpdated?: (
    vault: VaultPayload,
    message?: string,
    action?: 'restore' | 'delete' | 'clear'
  ) => void;
}

const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;

function toLocalDateTimeInput(iso: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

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

function readFileAsText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.onerror = () => reject(new Error('Datei konnte nicht gelesen werden'));
    reader.readAsText(file);
  });
}

export function EntryEditorModal({
  folders,
  defaultFolderId,
  editingEntry,
  onClose,
  onSaved,
  onHistoryUpdated,
}: EntryEditorModalProps) {
  const [activeTab, setActiveTab] = useState<EditorTab>('general');

  // General fields
  const [formTitle, setFormTitle] = useState(editingEntry?.title || '');
  const [formFolderId, setFormFolderId] = useState(editingEntry?.folderId || defaultFolderId);
  const [formUsername, setFormUsername] = useState(editingEntry?.username || '');
  const [formPassword, setFormPassword] = useState(
    editingEntry
      ? editingEntry.password
      : generateSecurePassword({ length: 24, uppercase: true, lowercase: true, digits: true, symbols: true })
  );
  const [formUrl, setFormUrl] = useState(editingEntry?.url || '');
  const [formNotes, setFormNotes] = useState(editingEntry?.notes || '');
  const [formTotp, setFormTotp] = useState(editingEntry?.totpSecret || '');
  const [formTags, setFormTags] = useState(editingEntry ? editingEntry.tags.join(', ') : '');
  const [formFavorite, setFormFavorite] = useState(Boolean(editingEntry?.isFavorite));
  const [genLength, setGenLength] = useState(24);
  const [genSymbols, setGenSymbols] = useState(true);

  // Additional properties (Custom Fields)
  const [customFields, setCustomFields] = useState<VaultCustomField[]>(
    editingEntry ? editingEntry.customFields.map((cf) => ({ ...cf })) : []
  );

  // Attachments
  const [existingAttachments, setExistingAttachments] = useState(
    editingEntry ? editingEntry.attachments.filter((a) => !a.isKeeAgentSettings) : []
  );
  const [removedAttachmentNames, setRemovedAttachmentNames] = useState<string[]>([]);
  const [pendingAttachments, setPendingAttachments] = useState<PendingAttachment[]>([]);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // SSH Key (KeePassXC / KeeAgent)
  const [sshEnabled, setSshEnabled] = useState(Boolean(editingEntry?.sshKey?.enabled));
  const [sshAttachmentName, setSshAttachmentName] = useState(editingEntry?.sshKey?.attachmentName || 'id_ed25519');
  const [sshPrivateKeyPem, setSshPrivateKeyPem] = useState(editingEntry?.sshKey?.privateKeyPreview || '');
  const [sshPublicKey, setSshPublicKey] = useState(editingEntry?.sshKey?.publicKey || '');
  const [sshFingerprint, setSshFingerprint] = useState(editingEntry?.sshKey?.fingerprint || '');
  const [sshAddAtOpen, setSshAddAtOpen] = useState(editingEntry?.sshKey ? editingEntry.sshKey.addAtOpen : true);
  const [sshRemoveAtClose, setSshRemoveAtClose] = useState(
    editingEntry?.sshKey ? editingEntry.sshKey.removeAtClose : true
  );
  const [sshConfirmUse, setSshConfirmUse] = useState(Boolean(editingEntry?.sshKey?.confirmUse));
  const [sshModified, setSshModified] = useState(false);
  const [generatingSsh, setGeneratingSsh] = useState(false);

  // Passkey (KeePassXC KPEX_PASSKEY_*)
  const [passkeyEnabled, setPasskeyEnabled] = useState(Boolean(editingEntry?.passkey?.enabled));
  const [pkRelyingParty, setPkRelyingParty] = useState(editingEntry?.passkey?.relyingParty || '');
  const [pkUsername, setPkUsername] = useState(editingEntry?.passkey?.username || '');
  const [pkOrigin, setPkOrigin] = useState(editingEntry?.passkey?.origin || '');
  const [pkCredentialId, setPkCredentialId] = useState(editingEntry?.passkey?.credentialId || '');
  const [pkUserHandle, setPkUserHandle] = useState(editingEntry?.passkey?.userHandle || '');
  const [pkPrivateKeyPem, setPkPrivateKeyPem] = useState(editingEntry?.passkey?.privateKeyPem || '');
  const [pkBackupEligible, setPkBackupEligible] = useState(
    editingEntry?.passkey ? editingEntry.passkey.backupEligible : true
  );
  const [pkBackupState, setPkBackupState] = useState(editingEntry?.passkey ? editingEntry.passkey.backupState : true);
  const [generatingPasskey, setGeneratingPasskey] = useState(false);

  // Advanced: Expiry, Override URL, Auto-Type
  const [expires, setExpires] = useState(Boolean(editingEntry?.expires));
  const [expiryTimeLocal, setExpiryTimeLocal] = useState(toLocalDateTimeInput(editingEntry?.expiryTime || null));
  const [overrideUrl, setOverrideUrl] = useState(editingEntry?.overrideUrl || '');
  const [autoTypeEnabled, setAutoTypeEnabled] = useState(editingEntry ? editingEntry.autoType.enabled : true);
  const [autoTypeSequence, setAutoTypeSequence] = useState(editingEntry?.autoType.defaultSequence || '');
  const [autoTypeItems, setAutoTypeItems] = useState<VaultAutoTypeItem[]>(
    editingEntry ? editingEntry.autoType.items.map((it) => ({ ...it })) : []
  );

  const [saving, setSaving] = useState(false);
  const [editorError, setEditorError] = useState<string | null>(null);

  const formStrength = evaluatePasswordStrength(formPassword);
  const personalFolders = folders;

  const handleAttachmentFileSelect = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setEditorError(null);
    const nextPending: PendingAttachment[] = [];
    for (const file of Array.from(files)) {
      if (file.size > MAX_ATTACHMENT_BYTES) {
        setEditorError(`Datei "${file.name}" überschreitet das Limit von 5 MB.`);
        continue;
      }
      if (file.size === 0) {
        setEditorError(`Datei "${file.name}" ist leer und kann nicht angehängt werden.`);
        continue;
      }
      try {
        const contentBase64 = await readFileAsBase64(file);
        nextPending.push({
          name: file.name,
          sizeBytes: file.size,
          contentBase64,
          protected: false,
        });
      } catch (err) {
        setEditorError(err instanceof Error ? err.message : 'Datei konnte nicht gelesen werden');
      }
    }
    if (nextPending.length > 0) {
      setPendingAttachments((prev) => [...prev, ...nextPending]);
    }
  };

  const handleGenerateSshKey = async () => {
    setEditorError(null);
    setGeneratingSsh(true);
    try {
      const comment = formUsername.trim()
        ? `${formUsername.trim()}@${formTitle.trim().toLowerCase().replace(/\s+/g, '-') || 'tresor-rs'}`
        : undefined;
      const generated = await api.generateSshKey(comment);
      setSshEnabled(true);
      setSshAttachmentName(generated.attachmentName);
      setSshPrivateKeyPem(generated.privateKeyPem);
      setSshPublicKey(generated.publicKey);
      setSshFingerprint(generated.fingerprint);
      setSshModified(true);
    } catch (err) {
      setEditorError(err instanceof Error ? err.message : 'SSH-Schlüssel konnte nicht erzeugt werden');
    } finally {
      setGeneratingSsh(false);
    }
  };

  const handleImportSshKeyFile = async (file: File | null, kind: 'private' | 'public') => {
    if (!file) return;
    if (file.size > 256 * 1024) {
      setEditorError('Schlüsseldatei ist ungewöhnlich groß (max. 256 KB für SSH-Schlüssel).');
      return;
    }
    try {
      const text = await readFileAsText(file);
      if (kind === 'private') {
        setSshPrivateKeyPem(text);
        if (file.name && !file.name.endsWith('.pub')) {
          setSshAttachmentName(file.name);
        }
      } else {
        setSshPublicKey(text.trim());
      }
      setSshEnabled(true);
      setSshModified(true);
    } catch (err) {
      setEditorError(err instanceof Error ? err.message : 'Schlüsseldatei konnte nicht gelesen werden');
    }
  };

  const handleGeneratePasskey = async () => {
    setEditorError(null);
    setGeneratingPasskey(true);
    try {
      let rpCandidate = pkRelyingParty.trim();
      if (!rpCandidate && formUrl.trim()) {
        try {
          rpCandidate = new URL(formUrl.trim()).hostname;
        } catch {
          rpCandidate = formUrl.trim();
        }
      }
      const generated = await api.generatePasskey(rpCandidate || 'example.com', pkUsername || formUsername);
      setPasskeyEnabled(true);
      setPkRelyingParty(generated.relyingParty);
      setPkUsername(generated.username);
      setPkOrigin(generated.origin || `https://${generated.relyingParty}`);
      setPkCredentialId(generated.credentialId);
      setPkUserHandle(generated.userHandle);
      setPkPrivateKeyPem(generated.privateKeyPem);
      setPkBackupEligible(generated.backupEligible);
      setPkBackupState(generated.backupState);
    } catch (err) {
      setEditorError(err instanceof Error ? err.message : 'Passkey konnte nicht erzeugt werden');
    } finally {
      setGeneratingPasskey(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!formTitle.trim()) {
      setActiveTab('general');
      setEditorError('Bitte geben Sie einen Titel für den Eintrag ein.');
      return;
    }
    setEditorError(null);
    setSaving(true);
    try {
      const payload: VaultEntryUpsertPayload = {
        folderId: formFolderId || undefined,
        title: formTitle.trim(),
        username: formUsername,
        password: formPassword,
        url: formUrl,
        notes: formNotes,
        totpSecret: formTotp,
        tags: formTags
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
        customFields: customFields.filter((cf) => cf.key.trim()),
        isFavorite: formFavorite,
        newAttachments: pendingAttachments.map((a) => ({
          name: a.name,
          contentBase64: a.contentBase64,
          protected: a.protected,
        })),
        removeAttachmentNames: removedAttachmentNames.length > 0 ? removedAttachmentNames : undefined,
        expires,
        expiryTime: expires && expiryTimeLocal ? new Date(expiryTimeLocal).toISOString() : null,
        overrideUrl,
        autoType: {
          enabled: autoTypeEnabled,
          defaultSequence: autoTypeSequence,
          items: autoTypeItems.filter((it) => it.window.trim() || it.keystrokeSequence.trim()),
        },
        passkey: passkeyEnabled
          ? {
              enabled: true,
              relyingParty: pkRelyingParty.trim(),
              username: pkUsername.trim(),
              origin: pkOrigin.trim() || undefined,
              credentialId: pkCredentialId.trim(),
              userHandle: pkUserHandle.trim(),
              privateKeyPem: pkPrivateKeyPem.trim(),
              backupEligible: pkBackupEligible,
              backupState: pkBackupState,
            }
          : null,
        sshKey: sshEnabled
          ? {
              enabled: true,
              attachmentName: sshAttachmentName.trim() || 'id_ed25519',
              privateKeyPem: sshModified || !editingEntry?.sshKey ? sshPrivateKeyPem : undefined,
              publicKey: sshModified || !editingEntry?.sshKey ? sshPublicKey : undefined,
              addAtOpen: sshAddAtOpen,
              removeAtClose: sshRemoveAtClose,
              confirmUse: sshConfirmUse,
            }
          : editingEntry?.sshKey
            ? { enabled: false }
            : undefined,
      };

      const res = editingEntry
        ? await api.updateEntry(editingEntry.id, payload)
        : await api.createEntry(payload);
      onSaved(res.entryId, res.vault);
    } catch (err) {
      setEditorError(err instanceof Error ? err.message : 'Speichern fehlgeschlagen');
    } finally {
      setSaving(false);
    }
  };

  const tabs: Array<{ id: EditorTab; label: string; count?: number; icon: React.ReactNode }> = [
    { id: 'general', label: 'Allgemein', icon: <SlidersHorizontal className="w-3.5 h-3.5" /> },
    {
      id: 'properties',
      label: 'Eigenschaften',
      count: customFields.filter((f) => f.key.trim()).length || undefined,
      icon: <Plus className="w-3.5 h-3.5" />,
    },
    {
      id: 'attachments',
      label: 'Anhänge',
      count: existingAttachments.length + pendingAttachments.length || undefined,
      icon: <Paperclip className="w-3.5 h-3.5" />,
    },
    {
      id: 'ssh',
      label: 'SSH-Key',
      count: sshEnabled ? 1 : undefined,
      icon: <Terminal className="w-3.5 h-3.5" />,
    },
    {
      id: 'passkey',
      label: 'Passkey',
      count: passkeyEnabled ? 1 : undefined,
      icon: <Fingerprint className="w-3.5 h-3.5" />,
    },
    {
      id: 'advanced',
      label: 'Erweitert',
      icon: <FileKey2 className="w-3.5 h-3.5" />,
    },
    ...(editingEntry
      ? [
          {
            id: 'history' as EditorTab,
            label: 'Verlauf',
            count: editingEntry.historyCount || undefined,
            icon: <History className="w-3.5 h-3.5" />,
          },
        ]
      : []),
  ];

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="entry-modal-title"
    >
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg max-w-2xl w-full max-h-[92vh] flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0">
          <div>
            <h3 id="entry-modal-title" className="font-display text-base font-semibold text-slate-900 dark:text-white">
              {editingEntry ? 'KeePassXC-Eintrag bearbeiten' : 'Neuen KeePassXC-Eintrag anlegen'}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Vollständig kompatibel mit KDBX 4.0, KeePassXC SSH-Agent, Anhängen und WebAuthn-Passkeys
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-white rounded-md"
            aria-label="Schließen"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Tab Bar */}
        <div className="px-6 pt-3 pb-0 border-b border-slate-200 dark:border-slate-800 flex items-center gap-1 overflow-x-auto shrink-0">
          {tabs.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'border-blue-700 dark:border-blue-400 text-blue-700 dark:text-blue-400'
                    : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {tab.icon}
                <span>{tab.label}</span>
                {tab.count !== undefined && (
                  <span className="font-mono tabular-nums text-[11px] opacity-75">({tab.count})</span>
                )}
              </button>
            );
          })}
        </div>

        {/* Form Body */}
        <form onSubmit={handleSave} className="flex flex-col flex-1 min-h-0">
          <div className="p-6 space-y-4 overflow-y-auto flex-1">
            {editorError && (
              <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                {editorError}
              </div>
            )}

            {/* TAB 1: GENERAL */}
            {activeTab === 'general' && (
              <div className="space-y-4">
                <div className="grid sm:grid-cols-2 gap-4">
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Titel</span>
                    <input
                      type="text"
                      required
                      value={formTitle}
                      onChange={(e) => setFormTitle(e.target.value)}
                      placeholder="z. B. Hetzner Cloud oder Bastion SSH"
                      className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                    />
                  </label>

                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Ordner</span>
                    <select
                      value={formFolderId}
                      onChange={(e) => setFormFolderId(e.target.value)}
                      className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                    >
                      {personalFolders.map((f) => (
                        <option key={f.id} value={f.id}>
                          {f.name}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>

                <div className="grid sm:grid-cols-2 gap-4">
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      Benutzername / E-Mail
                    </span>
                    <input
                      type="text"
                      value={formUsername}
                      onChange={(e) => setFormUsername(e.target.value)}
                      placeholder="name@unternehmen.de"
                      className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                    />
                  </label>

                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Webseite / URL</span>
                    <input
                      type="text"
                      value={formUrl}
                      onChange={(e) => setFormUrl(e.target.value)}
                      placeholder="https://console.example.de"
                      className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                    />
                  </label>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      Passwort {sshEnabled ? '(dient auch als SSH-Key-Passphrase)' : ''}
                    </span>
                    <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {formStrength.label} · {formStrength.bits} Bit
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={formPassword}
                      onChange={(e) => setFormPassword(e.target.value)}
                      placeholder="Passwort oder Passphrase (optional bei reinem Passkey)"
                      className="flex-1 px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                    />
                    <button
                      type="button"
                      onClick={() =>
                        setFormPassword(
                          generateSecurePassword({
                            length: genLength,
                            uppercase: true,
                            lowercase: true,
                            digits: true,
                            symbols: genSymbols,
                          })
                        )
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-md whitespace-nowrap shrink-0"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>Generieren</span>
                    </button>
                  </div>
                  <div className="flex flex-wrap items-center gap-4 text-xs text-slate-600 dark:text-slate-400">
                    <label className="flex items-center gap-2">
                      <span>Länge:</span>
                      <input
                        type="range"
                        min={12}
                        max={48}
                        value={genLength}
                        onChange={(e) => {
                          const len = Number(e.target.value);
                          setGenLength(len);
                          setFormPassword(
                            generateSecurePassword({
                              length: len,
                              uppercase: true,
                              lowercase: true,
                              digits: true,
                              symbols: genSymbols,
                            })
                          );
                        }}
                        className="w-24"
                      />
                      <span className="font-mono tabular-nums w-6">{genLength}</span>
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={genSymbols}
                        onChange={(e) => setGenSymbols(e.target.checked)}
                        className="rounded border-slate-300 dark:border-slate-600"
                      />
                      <span>Sonderzeichen</span>
                    </label>
                  </div>
                </div>

                <div className="grid sm:grid-cols-2 gap-4">
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      TOTP-Geheimnis (Base32 oder otpauth://)
                    </span>
                    <input
                      type="text"
                      value={formTotp}
                      onChange={(e) => setFormTotp(e.target.value)}
                      placeholder="JBSWY3DPEHPK3PXP"
                      className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                    />
                  </label>

                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      Tags (kommagetrennt)
                    </span>
                    <input
                      type="text"
                      value={formTags}
                      onChange={(e) => setFormTags(e.target.value)}
                      placeholder="Produktion, Cloud, SSH"
                      className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                    />
                  </label>
                </div>

                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Notizen</span>
                  <textarea
                    rows={3}
                    value={formNotes}
                    onChange={(e) => setFormNotes(e.target.value)}
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                  />
                </label>

                <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={formFavorite}
                    onChange={(e) => setFormFavorite(e.target.checked)}
                    className="rounded border-slate-300 dark:border-slate-600 text-blue-700"
                  />
                  <span>Als Favorit anheften</span>
                </label>
              </div>
            )}

            {/* TAB 2: ADDITIONAL PROPERTIES (CUSTOM ATTRIBUTES) */}
            {activeTab === 'properties' && (
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <h4 className="text-sm font-medium text-slate-900 dark:text-slate-100">
                      Zusätzliche Eigenschaften (KDBX4-Attribute)
                    </h4>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Beliebige Schlüssel-Wert-Felder wie API-Tokens, PINs, Kundennummern oder Datenbank-Hosts.
                      Geschützte Felder werden im Speicher als ProtectedValue verschlüsselt.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      setCustomFields((prev) => [...prev, { key: '', value: '', protected: false }])
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap shrink-0"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Feld hinzufügen</span>
                  </button>
                </div>

                {customFields.length === 0 ? (
                  <div className="py-10 text-center border border-dashed border-slate-300 dark:border-slate-700 rounded-md space-y-2">
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Noch keine zusätzlichen Eigenschaften definiert.
                    </p>
                    <button
                      type="button"
                      onClick={() => setCustomFields([{ key: '', value: '', protected: false }])}
                      className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline"
                    >
                      Erste Eigenschaft anlegen
                    </button>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {customFields.map((cf, idx) => (
                      <div
                        key={idx}
                        className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-2.5"
                      >
                        <div className="grid sm:grid-cols-12 gap-2.5 items-center">
                          <input
                            type="text"
                            value={cf.key}
                            onChange={(e) =>
                              setCustomFields((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, key: e.target.value } : item))
                              )
                            }
                            placeholder="Feldname (z. B. API-Token, Kundennummer)"
                            className="sm:col-span-5 px-2.5 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                          />
                          <input
                            type={cf.protected ? 'password' : 'text'}
                            value={cf.value}
                            onChange={(e) =>
                              setCustomFields((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, value: e.target.value } : item))
                              )
                            }
                            placeholder="Wert"
                            className="sm:col-span-6 px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                          />
                          <div className="sm:col-span-1 flex justify-end">
                            <button
                              type="button"
                              onClick={() => setCustomFields((prev) => prev.filter((_, i) => i !== idx))}
                              className="p-1.5 text-slate-500 hover:text-red-600 dark:hover:text-red-400 rounded"
                              aria-label="Feld entfernen"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                        <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={cf.protected}
                            onChange={(e) =>
                              setCustomFields((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, protected: e.target.checked } : item))
                              )
                            }
                            className="rounded border-slate-300 dark:border-slate-600"
                          />
                          <span>Geschützt speichern (im Speicher verschlüsselt & maskiert)</span>
                        </label>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* TAB 3: ATTACHMENTS */}
            {activeTab === 'attachments' && (
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <h4 className="text-sm font-medium text-slate-900 dark:text-slate-100">
                      Dateianhänge in KDBX4 (Binaries)
                    </h4>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Zertifikate, Wiederherstellungscodes, VPN-Profile oder Lizenzen direkt verschlüsselt in der
                      KDBX4-Datei ablegen (max. 5 MB pro Datei).
                    </p>
                  </div>
                  <div>
                    <input
                      ref={fileInputRef}
                      type="file"
                      multiple
                      className="hidden"
                      onChange={(e) => {
                        void handleAttachmentFileSelect(e.target.files);
                        e.target.value = '';
                      }}
                    />
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap shrink-0"
                    >
                      <Upload className="w-3.5 h-3.5" />
                      <span>Datei auswählen</span>
                    </button>
                  </div>
                </div>

                {existingAttachments.length === 0 && pendingAttachments.length === 0 ? (
                  <div className="py-10 text-center border border-dashed border-slate-300 dark:border-slate-700 rounded-md space-y-2">
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Diesem Eintrag sind noch keine Dateien angehängt.
                    </p>
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline"
                    >
                      Datei von diesem Gerät anhängen
                    </button>
                  </div>
                ) : (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
                    {existingAttachments.map((att) => (
                      <div
                        key={`existing-${att.name}`}
                        className="px-3.5 py-2.5 bg-white dark:bg-slate-950 flex items-center justify-between gap-3"
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                            {att.name}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center gap-2 font-mono tabular-nums">
                            <span>{formatBytes(att.sizeBytes)}</span>
                            <span aria-hidden="true">·</span>
                            <span>{att.isProtected ? 'Geschützt' : 'Gespeichert'}</span>
                            {att.isSshPrivateKey && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span className="text-blue-700 dark:text-blue-400">SSH-Privatschlüssel</span>
                              </>
                            )}
                            {att.isSshPublicKey && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span>SSH-Public-Key</span>
                              </>
                            )}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            setExistingAttachments((prev) => prev.filter((x) => x.name !== att.name));
                            setRemovedAttachmentNames((prev) => Array.from(new Set([...prev, att.name])));
                          }}
                          className="p-1.5 text-slate-500 hover:text-red-600 dark:hover:text-red-400 rounded shrink-0"
                          title="Anhang entfernen"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}

                    {pendingAttachments.map((att, idx) => (
                      <div
                        key={`pending-${att.name}-${idx}`}
                        className="px-3.5 py-2.5 bg-blue-50/40 dark:bg-blue-950/20 flex items-center justify-between gap-3"
                      >
                        <div className="min-w-0 space-y-1">
                          <div className="text-xs font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                            {att.name}
                          </div>
                          <div className="flex items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400">
                            <span className="font-mono tabular-nums">{formatBytes(att.sizeBytes)}</span>
                            <span aria-hidden="true">·</span>
                            <span className="text-blue-700 dark:text-blue-400">Wird beim Speichern hochgeladen</span>
                            <label className="inline-flex items-center gap-1 cursor-pointer ml-2">
                              <input
                                type="checkbox"
                                checked={att.protected}
                                onChange={(e) =>
                                  setPendingAttachments((prev) =>
                                    prev.map((item, i) =>
                                      i === idx ? { ...item, protected: e.target.checked } : item
                                    )
                                  )
                                }
                                className="rounded border-slate-300 dark:border-slate-600"
                              />
                              <span>Geschützt</span>
                            </label>
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => setPendingAttachments((prev) => prev.filter((_, i) => i !== idx))}
                          className="p-1.5 text-slate-500 hover:text-red-600 dark:hover:text-red-400 rounded shrink-0"
                          title="Aus Warteschlange entfernen"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* TAB 4: SSH KEY (KEEPASSXC SSH AGENT / KEEAGENT) */}
            {activeTab === 'ssh' && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <label className="inline-flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={sshEnabled}
                      onChange={(e) => {
                        setSshEnabled(e.target.checked);
                        setSshModified(true);
                      }}
                      className="rounded border-slate-300 dark:border-slate-600"
                    />
                    <span className="text-sm font-medium text-slate-900 dark:text-slate-100">
                      SSH-Schlüssel (KeePassXC SSH-Agent) aktivieren
                    </span>
                  </label>

                  <button
                    type="button"
                    disabled={generatingSsh}
                    onClick={() => void handleGenerateSshKey()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md whitespace-nowrap shrink-0"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${generatingSsh ? 'animate-spin' : ''}`} />
                    <span>{generatingSsh ? 'Erzeuge Ed25519…' : 'Ed25519-Schlüssel generieren'}</span>
                  </button>
                </div>

                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Speichert den privaten Schlüssel (OpenSSH-Format), den öffentlichen Schlüssel (.pub) und die
                  <span className="font-mono"> KeeAgent.settings</span>-Konfiguration als KDBX4-Anhänge. Die
                  Schlüssel-Passphrase entspricht dem Passwort-Feld unter „Allgemein“.
                </p>

                {sshEnabled && (
                  <div className="space-y-4 pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="grid sm:grid-cols-2 gap-4">
                      <label className="block space-y-1">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Dateiname im KDBX4-Anhang
                        </span>
                        <input
                          type="text"
                          value={sshAttachmentName}
                          onChange={(e) => {
                            setSshAttachmentName(e.target.value);
                            setSshModified(true);
                          }}
                          placeholder="id_ed25519"
                          className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        />
                      </label>

                      <div className="space-y-1">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Vorhandene Schlüsseldatei importieren
                        </span>
                        <div className="flex items-center gap-2">
                          <label className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-md cursor-pointer whitespace-nowrap">
                            <Upload className="w-3.5 h-3.5" />
                            <span>Private Key</span>
                            <input
                              type="file"
                              className="hidden"
                              onChange={(e) => {
                                void handleImportSshKeyFile(e.target.files?.[0] || null, 'private');
                                e.target.value = '';
                              }}
                            />
                          </label>
                          <label className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-md cursor-pointer whitespace-nowrap">
                            <Upload className="w-3.5 h-3.5" />
                            <span>Public Key (.pub)</span>
                            <input
                              type="file"
                              className="hidden"
                              onChange={(e) => {
                                void handleImportSshKeyFile(e.target.files?.[0] || null, 'public');
                                e.target.value = '';
                              }}
                            />
                          </label>
                        </div>
                      </div>
                    </div>

                    {sshFingerprint && (
                      <div className="text-xs text-slate-600 dark:text-slate-400">
                        <span>Fingerabdruck: </span>
                        <span className="font-mono text-slate-900 dark:text-slate-100">{sshFingerprint}</span>
                      </div>
                    )}

                    <label className="block space-y-1">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Öffentlicher Schlüssel (authorized_keys)
                      </span>
                      <textarea
                        rows={2}
                        value={sshPublicKey}
                        onChange={(e) => {
                          setSshPublicKey(e.target.value);
                          setSshModified(true);
                        }}
                        placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... benutzer@host"
                        className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                      />
                    </label>

                    <label className="block space-y-1">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Privater Schlüssel (OpenSSH / PEM — wird als geschützter Anhang gespeichert)
                      </span>
                      <textarea
                        rows={5}
                        value={sshPrivateKeyPem}
                        onChange={(e) => {
                          setSshPrivateKeyPem(e.target.value);
                          setSshModified(true);
                        }}
                        placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;..."
                        className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                      />
                    </label>

                    <div className="grid sm:grid-cols-3 gap-3 pt-1">
                      <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={sshAddAtOpen}
                          onChange={(e) => setSshAddAtOpen(e.target.checked)}
                          className="rounded border-slate-300 dark:border-slate-600"
                        />
                        <span>Beim Öffnen laden</span>
                      </label>
                      <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={sshRemoveAtClose}
                          onChange={(e) => setSshRemoveAtClose(e.target.checked)}
                          className="rounded border-slate-300 dark:border-slate-600"
                        />
                        <span>Beim Sperren entfernen</span>
                      </label>
                      <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={sshConfirmUse}
                          onChange={(e) => setSshConfirmUse(e.target.checked)}
                          className="rounded border-slate-300 dark:border-slate-600"
                        />
                        <span>Nutzung bestätigen</span>
                      </label>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* TAB 5: PASSKEY (KEEPASSXC KPEX_PASSKEY_*) */}
            {activeTab === 'passkey' && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <label className="inline-flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={passkeyEnabled}
                      onChange={(e) => setPasskeyEnabled(e.target.checked)}
                      className="rounded border-slate-300 dark:border-slate-600"
                    />
                    <span className="text-sm font-medium text-slate-900 dark:text-slate-100">
                      WebAuthn-Passkey (KeePassXC KPEX_PASSKEY) aktivieren
                    </span>
                  </label>

                  <button
                    type="button"
                    disabled={generatingPasskey}
                    onClick={() => void handleGeneratePasskey()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md whitespace-nowrap shrink-0"
                  >
                    <Fingerprint className="w-3.5 h-3.5" />
                    <span>{generatingPasskey ? 'Erzeuge Passkey…' : 'Passkey (P-256) erzeugen'}</span>
                  </button>
                </div>

                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Verwendet exakt die nativen KeePassXC-Attribute (<span className="font-mono">KPEX_PASSKEY_RELYING_PARTY</span>,{' '}
                  <span className="font-mono">KPEX_PASSKEY_CREDENTIAL_ID</span>,{' '}
                  <span className="font-mono">KPEX_PASSKEY_PRIVATE_KEY_PEM</span>), sodass Passkeys nach WebDAV-Sync
                  direkt im KeePassXC-Browser-Plugin nutzbar sind.
                </p>

                {passkeyEnabled && (
                  <div className="space-y-4 pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="grid sm:grid-cols-2 gap-4">
                      <label className="block space-y-1">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Relying Party (Domain)
                        </span>
                        <input
                          type="text"
                          value={pkRelyingParty}
                          onChange={(e) => setPkRelyingParty(e.target.value)}
                          placeholder="github.com"
                          className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        />
                      </label>

                      <label className="block space-y-1">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Passkey-Benutzername
                        </span>
                        <input
                          type="text"
                          value={pkUsername}
                          onChange={(e) => setPkUsername(e.target.value)}
                          placeholder="admin@unternehmen.de"
                          className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        />
                      </label>
                    </div>

                    <div className="grid sm:grid-cols-2 gap-4">
                      <label className="block space-y-1">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Credential ID (Base64URL)
                        </span>
                        <input
                          type="text"
                          value={pkCredentialId}
                          onChange={(e) => setPkCredentialId(e.target.value)}
                          className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        />
                      </label>

                      <label className="block space-y-1">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          User Handle (Base64URL)
                        </span>
                        <input
                          type="text"
                          value={pkUserHandle}
                          onChange={(e) => setPkUserHandle(e.target.value)}
                          className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        />
                      </label>
                    </div>

                    <label className="block space-y-1">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Origin (optional)</span>
                      <input
                        type="text"
                        value={pkOrigin}
                        onChange={(e) => setPkOrigin(e.target.value)}
                        placeholder="https://github.com"
                        className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                      />
                    </label>

                    <label className="block space-y-1">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Privater ECDSA P-256 Schlüssel (PKCS#8 PEM, ProtectedValue)
                      </span>
                      <textarea
                        rows={4}
                        value={pkPrivateKeyPem}
                        onChange={(e) => setPkPrivateKeyPem(e.target.value)}
                        placeholder="-----BEGIN PRIVATE KEY-----&#10;..."
                        className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                      />
                    </label>

                    <div className="flex flex-wrap items-center gap-6">
                      <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={pkBackupEligible}
                          onChange={(e) => setPkBackupEligible(e.target.checked)}
                          className="rounded border-slate-300 dark:border-slate-600"
                        />
                        <span>Backup Eligible (Flag BE)</span>
                      </label>
                      <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={pkBackupState}
                          onChange={(e) => setPkBackupState(e.target.checked)}
                          className="rounded border-slate-300 dark:border-slate-600"
                        />
                        <span>Backed Up (Flag BS)</span>
                      </label>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* TAB 6: ADVANCED (EXPIRY, AUTO-TYPE, OVERRIDE URL) */}
            {activeTab === 'advanced' && (
              <div className="space-y-5">
                <div className="space-y-3">
                  <h4 className="text-sm font-medium text-slate-900 dark:text-slate-100">Ablaufdatum & URL-Override</h4>
                  <div className="flex flex-wrap items-center gap-4">
                    <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={expires}
                        onChange={(e) => setExpires(e.target.checked)}
                        className="rounded border-slate-300 dark:border-slate-600"
                      />
                      <span>Eintrag läuft ab am:</span>
                    </label>
                    {expires && (
                      <input
                        type="datetime-local"
                        value={expiryTimeLocal}
                        onChange={(e) => setExpiryTimeLocal(e.target.value)}
                        className="px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                      />
                    )}
                  </div>

                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      URL-Überschreibung (KeePassXC Override URL)
                    </span>
                    <input
                      type="text"
                      value={overrideUrl}
                      onChange={(e) => setOverrideUrl(e.target.value)}
                      placeholder="z. B. cmd://ssh {USERNAME}@{URL:RMVSCM}"
                      className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                    />
                  </label>
                </div>

                <div className="space-y-3 pt-4 border-t border-slate-200 dark:border-slate-800">
                  <div className="flex items-center justify-between">
                    <label className="inline-flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={autoTypeEnabled}
                        onChange={(e) => setAutoTypeEnabled(e.target.checked)}
                        className="rounded border-slate-300 dark:border-slate-600"
                      />
                      <span>Auto-Type für diesen Eintrag aktivieren</span>
                    </label>
                  </div>

                  {autoTypeEnabled && (
                    <div className="space-y-3">
                      <label className="block space-y-1">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Standard-Tastensequenz (leer = Gruppen-Standard)
                        </span>
                        <input
                          type="text"
                          value={autoTypeSequence}
                          onChange={(e) => setAutoTypeSequence(e.target.value)}
                          placeholder="{USERNAME}{TAB}{PASSWORD}{ENTER}"
                          className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        />
                      </label>

                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                            Fenster-Zuordnungen (Window Associations)
                          </span>
                          <button
                            type="button"
                            onClick={() =>
                              setAutoTypeItems((prev) => [
                                ...prev,
                                { window: '', keystrokeSequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}' },
                              ])
                            }
                            className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline"
                          >
                            + Fensterregel
                          </button>
                        </div>

                        {autoTypeItems.map((item, idx) => (
                          <div key={idx} className="grid sm:grid-cols-12 gap-2 items-center">
                            <input
                              type="text"
                              value={item.window}
                              onChange={(e) =>
                                setAutoTypeItems((prev) =>
                                  prev.map((it, i) => (i === idx ? { ...it, window: e.target.value } : it))
                                )
                              }
                              placeholder="*Fenstertitel*"
                              className="sm:col-span-5 px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded"
                            />
                            <input
                              type="text"
                              value={item.keystrokeSequence}
                              onChange={(e) =>
                                setAutoTypeItems((prev) =>
                                  prev.map((it, i) => (i === idx ? { ...it, keystrokeSequence: e.target.value } : it))
                                )
                              }
                              placeholder="{USERNAME}{TAB}{PASSWORD}{ENTER}"
                              className="sm:col-span-6 px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded"
                            />
                            <div className="sm:col-span-1 flex justify-end">
                              <button
                                type="button"
                                onClick={() => setAutoTypeItems((prev) => prev.filter((_, i) => i !== idx))}
                                className="p-1.5 text-slate-500 hover:text-red-600 dark:hover:text-red-400 rounded"
                                aria-label="Fensterregel entfernen"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TAB 7: HISTORY (KEEPASSXC VERLAUF) */}
            {activeTab === 'history' && editingEntry && (
              <div className="space-y-3">
                <EntryHistoryPanel
                  entry={editingEntry}
                  onVaultUpdated={(updatedVault, message, action) => {
                    onHistoryUpdated?.(updatedVault, message, action);
                  }}
                />
              </div>
            )}
          </div>

          {/* Footer */}
          <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 shrink-0 bg-slate-50/70 dark:bg-slate-950/60">
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              {editingEntry ? 'Vorherige Version wird automatisch im KDBX4-Verlauf gesichert' : 'Wird als nativer KDBX4-Eintrag verschlüsselt'}
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 rounded-md whitespace-nowrap"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md whitespace-nowrap"
              >
                {saving ? 'Wird in KDBX4 gespeichert…' : 'In KDBX4 speichern'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
