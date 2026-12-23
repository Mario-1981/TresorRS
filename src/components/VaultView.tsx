import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowLeft,
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  Fingerprint,
  Folder,
  FolderPlus,
  History,
  KeyRound,
  Paperclip,
  Pencil,
  Plus,
  RotateCcw,
  Search,
  Share2,
  Star,
  Terminal,
  Trash2,
  Upload,
} from 'lucide-react';
import { api } from '../api';
import type {
  OutgoingShare,
  PublicUser,
  ShareFieldOptions,
  ShareItemType,
  VaultEntry,
  VaultFolder,
  VaultPayload,
} from '../types';
import {
  computeTotpCode,
  evaluatePasswordStrength,
  formatBytes,
  formatDateTime,
  isSafeHttpUrl,
} from '../utils/password';
import { EntryEditorModal } from './EntryEditorModal';
import { EntryHistoryPanel } from './EntryHistoryPanel';
import { ImportVaultModal } from './ImportVaultModal';
import { ShareItemModal } from './ShareItemModal';
import { getFolderAncestorIds, getFolderSubtreeIds } from '../utils/folders';

function formatCompactShareFields(fields?: ShareFieldOptions): string {
  if (!fields) return 'Benutzername, Passwort & URL';
  const extras: string[] = [];
  if (fields.includeNotes) extras.push('Notizen');
  if (fields.includeTotp) extras.push('2FA');
  if (fields.includeCustomFields) extras.push('Attribute');
  if (fields.includeAttachments) extras.push('Anhänge');
  if (fields.includeSshKey) extras.push('SSH-Key');
  if (fields.includePasskey) extras.push('Passkey');
  if (fields.includeMeta) extras.push('Tags/Ablauf');
  return extras.length === 0 ? 'Benutzername, Passwort & URL' : `Standard + ${extras.join(', ')}`;
}

interface VaultViewProps {
  currentUser: PublicUser;
  vault: VaultPayload | null;
  outgoingShares: OutgoingShare[];
  loading: boolean;
  selectedFolderId: string;
  onSelectFolder: (folderId: string) => void;
  onVaultUpdated: (vault: VaultPayload) => void;
  onSharesChanged: () => void;
  onOpenWebDav: () => void;
  onOpenShares: () => void;
  onCreateFolder?: (parentFolderId?: string | null) => void;
  onEditFolder?: (folder: VaultFolder) => void;
  onDeleteFolder?: (folder: VaultFolder) => void;
  createModalRequestNonce: number;
  onCreateModalRequestHandled?: () => void;
  focusEntryId?: string | null;
  onFocusEntryHandled?: () => void;
}

type FilterMode = 'all' | 'favorites' | 'shared' | 'totp' | 'ssh' | 'passkeys' | 'attachments';

const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;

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

export function VaultView({
  currentUser,
  vault,
  outgoingShares,
  loading,
  selectedFolderId,
  onSelectFolder,
  onVaultUpdated,
  onSharesChanged,
  onOpenWebDav,
  onOpenShares,
  onCreateFolder,
  onEditFolder,
  onDeleteFolder,
  createModalRequestNonce,
  onCreateModalRequestHandled,
  focusEntryId,
  onFocusEntryHandled,
}: VaultViewProps) {
  const [search, setSearch] = useState('');
  const [filterMode, setFilterMode] = useState<FilterMode>('all');
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [revealedPassword, setRevealedPassword] = useState(false);
  const [revealedKeys, setRevealedKeys] = useState<Record<string, boolean>>({});
  const [previewAttachmentName, setPreviewAttachmentName] = useState<string | null>(null);
  const [showHistorySection, setShowHistorySection] = useState(false);
  const [showAdvancedDetails, setShowAdvancedDetails] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [totpTick, setTotpTick] = useState(0);

  // Entry editor modal state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingEntry, setEditingEntry] = useState<VaultEntry | null>(null);

  // Share modal state
  const [shareModalTarget, setShareModalTarget] = useState<{
    itemType: ShareItemType;
    sourceItemId: string;
    editingShare?: OutgoingShare | null;
  } | null>(null);
  const [shareNotice, setShareNotice] = useState<string | null>(null);

  // Import modal state (available to every user)
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [importNotice, setImportNotice] = useState<string | null>(null);

  // Quick attachment upload in detail inspector
  const quickUploadRef = useRef<HTMLInputElement | null>(null);
  const [uploadingAttachment, setUploadingAttachment] = useState(false);

  // New folder inline form
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [actionError, setActionError] = useState<string | null>(null);

  // Recycle bin state
  const isRecycleBin = selectedFolderId === 'trash';
  const [recycleNotice, setRecycleNotice] = useState<{
    text: string;
    undoEntryId?: string;
    undoFolderId?: string;
  } | null>(null);
  const [restoreTargetFolderId, setRestoreTargetFolderId] = useState<string>('');
  const [confirmEmptyTrash, setConfirmEmptyTrash] = useState(false);
  const [confirmPurgeEntryId, setConfirmPurgeEntryId] = useState<string | null>(null);
  const [confirmPurgeFolderId, setConfirmPurgeFolderId] = useState<string | null>(null);
  const [recycleBusy, setRecycleBusy] = useState(false);

  // Live 1s ticker for TOTP codes
  useEffect(() => {
    const id = window.setInterval(() => setTotpTick((t) => t + 1), 1000);
    return () => window.clearInterval(id);
  }, []);

  // Trigger create modal from header CTA
  useEffect(() => {
    if (createModalRequestNonce > 0) {
      setEditingEntry(null);
      setEditorOpen(true);
      onCreateModalRequestHandled?.();
    }
  }, [createModalRequestNonce, onCreateModalRequestHandled]);

  // Focus a specific entry when navigated from DuplicatesView
  useEffect(() => {
    if (focusEntryId) {
      setSearch('');
      setFilterMode('all');
      setSelectedEntryId(focusEntryId);
      setMobileDetailOpen(true);
      onFocusEntryHandled?.();
    }
  }, [focusEntryId, onFocusEntryHandled]);

  // Return to list on mobile & clear inline trash confirmations if folder switches
  useEffect(() => {
    setMobileDetailOpen(false);
    setConfirmEmptyTrash(false);
    setConfirmPurgeEntryId(null);
    setConfirmPurgeFolderId(null);
  }, [selectedFolderId]);

  // Keep restore target folder synced with available active folders (default: Allgemein / root)
  useEffect(() => {
    if (!vault || vault.folders.length === 0) return;
    if (!restoreTargetFolderId || !vault.folders.some((f) => f.id === restoreTargetFolderId)) {
      const rootFolder = vault.folders.find((f) => f.isRoot) || vault.folders[0];
      setRestoreTargetFolderId(rootFolder.id);
    }
  }, [vault, restoreTargetFolderId]);

  const recycleBinEntries = vault?.recycleBin?.entries ?? [];
  const recycleBinFolders = vault?.recycleBin?.folders ?? [];

  const selectedFolderSubtreeIds = useMemo(() => {
    if (!vault || isRecycleBin || selectedFolderId === 'all') return null;
    return getFolderSubtreeIds(vault.folders, selectedFolderId);
  }, [vault, isRecycleBin, selectedFolderId]);

  const filteredEntries = useMemo(() => {
    if (!vault) return [];
    const q = search.trim().toLowerCase();
    const sourceEntries = isRecycleBin ? recycleBinEntries : vault.entries;
    return sourceEntries.filter((entry) => {
      if (!isRecycleBin && selectedFolderSubtreeIds && !selectedFolderSubtreeIds.has(entry.folderId)) {
        return false;
      }
      if (!isRecycleBin) {
        const visibleAttachmentCount = entry.attachments.filter((a) => !a.isKeeAgentSettings).length;
        if (filterMode === 'favorites' && !entry.isFavorite) return false;
        if (filterMode === 'totp' && !entry.totpSecret) return false;
        if (filterMode === 'ssh' && !entry.sshKey) return false;
        if (filterMode === 'passkeys' && !entry.passkey) return false;
        if (filterMode === 'shared') {
          const folderChain = [entry.folderId, ...getFolderAncestorIds(vault.folders, entry.folderId)];
          const isShared = outgoingShares.some(
            (s) =>
              (s.itemType === 'entry' && s.sourceItemId === entry.id) ||
              (s.itemType === 'folder' && folderChain.includes(s.sourceItemId))
          );
          if (!isShared) return false;
        }
        if (filterMode === 'attachments' && visibleAttachmentCount === 0) return false;
      }
      if (!q) return true;
      return (
        entry.title.toLowerCase().includes(q) ||
        entry.username.toLowerCase().includes(q) ||
        entry.url.toLowerCase().includes(q) ||
        entry.folderName.toLowerCase().includes(q) ||
        entry.notes.toLowerCase().includes(q) ||
        entry.tags.some((t) => t.toLowerCase().includes(q)) ||
        entry.customFields.some(
          (cf) => cf.key.toLowerCase().includes(q) || (!cf.protected && cf.value.toLowerCase().includes(q))
        ) ||
        entry.attachments.some((a) => a.name.toLowerCase().includes(q)) ||
        Boolean(entry.passkey?.relyingParty.toLowerCase().includes(q)) ||
        Boolean(entry.sshKey?.attachmentName.toLowerCase().includes(q))
      );
    });
  }, [vault, recycleBinEntries, isRecycleBin, outgoingShares, search, selectedFolderSubtreeIds, filterMode]);

  const sharesByEntryId = useMemo(() => {
    const map = new Map<string, OutgoingShare[]>();
    for (const s of outgoingShares) {
      if (s.itemType !== 'entry') continue;
      const list = map.get(s.sourceItemId) || [];
      list.push(s);
      map.set(s.sourceItemId, list);
    }
    return map;
  }, [outgoingShares]);

  const sharesByFolderId = useMemo(() => {
    const map = new Map<string, OutgoingShare[]>();
    for (const s of outgoingShares) {
      if (s.itemType !== 'folder') continue;
      const list = map.get(s.sourceItemId) || [];
      list.push(s);
      map.set(s.sourceItemId, list);
    }
    return map;
  }, [outgoingShares]);

  const selectedFolderShares = useMemo(() => {
    if (!vault || isRecycleBin || selectedFolderId === 'all') return [];
    const chain = [selectedFolderId, ...getFolderAncestorIds(vault.folders, selectedFolderId)];
    const collected: OutgoingShare[] = [];
    for (const fId of chain) {
      const list = sharesByFolderId.get(fId);
      if (list) collected.push(...list);
    }
    return collected;
  }, [vault, isRecycleBin, selectedFolderId, sharesByFolderId]);

  const selectedEntry = useMemo(() => {
    if (!vault) return null;
    if (selectedEntryId) {
      const exact = filteredEntries.find((e) => e.id === selectedEntryId);
      if (exact) return exact;
    }
    return filteredEntries[0] || null;
  }, [vault, filteredEntries, selectedEntryId]);

  useEffect(() => {
    setRevealedPassword(false);
    setRevealedKeys({});
    setPreviewAttachmentName(null);
    setShowHistorySection(false);
    setShowAdvancedDetails(false);
    setConfirmPurgeEntryId(null);
  }, [selectedEntry?.id]);

  const liveTotp = useMemo(() => {
    void totpTick;
    if (!selectedEntry?.totpSecret) return null;
    return computeTotpCode(selectedEntry.totpSecret);
  }, [selectedEntry?.totpSecret, totpTick]);

  const defaultPersonalFolderId = useMemo(() => {
    if (!vault) return '';
    return (
      vault.folders.find((f) => f.id === selectedFolderId)?.id ||
      vault.folders[0]?.id ||
      ''
    );
  }, [vault, selectedFolderId]);

  const copyValue = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(key);
      window.setTimeout(() => setCopiedField((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      setActionError('Zwischenablage nicht verfügbar');
    }
  };

  const toggleRevealKey = (key: string) => {
    setRevealedKeys((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleDeleteEntry = async (entry: VaultEntry, permanent = false) => {
    setActionError(null);
    setRecycleBusy(true);
    try {
      const res = await api.deleteEntry(entry.id, permanent || isRecycleBin);
      onVaultUpdated(res.vault);
      setConfirmPurgeEntryId(null);
      if (selectedEntryId === entry.id) {
        setSelectedEntryId(null);
      }
      if (res.permanent) {
        setRecycleNotice({
          text: `„${entry.title}“ wurde endgültig aus der KDBX4-Datenbank gelöscht.`,
        });
      } else {
        setRecycleNotice({
          text: `„${entry.title}“ wurde in den Papierkorb verschoben.`,
          undoEntryId: entry.id,
          undoFolderId: entry.folderId,
        });
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Löschen fehlgeschlagen');
    } finally {
      setRecycleBusy(false);
    }
  };

  const handleRestoreEntry = async (entryId: string, entryTitle?: string, targetFolderId?: string) => {
    setActionError(null);
    setRecycleBusy(true);
    try {
      const res = await api.restoreRecycledEntry(entryId, targetFolderId);
      onVaultUpdated(res.vault);
      setConfirmPurgeEntryId(null);
      if (selectedEntryId === entryId) {
        setSelectedEntryId(null);
      }
      const targetName =
        res.vault.folders.find((f) => f.id === res.targetFolderId)?.path || 'Allgemein';
      setRecycleNotice({
        text: entryTitle
          ? `„${entryTitle}“ wurde in den Ordner „${targetName}“ wiederhergestellt.`
          : `Eintrag wurde in den Ordner „${targetName}“ wiederhergestellt.`,
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Wiederherstellen fehlgeschlagen');
    } finally {
      setRecycleBusy(false);
    }
  };

  const handleRestoreFolder = async (folderId: string) => {
    setActionError(null);
    setRecycleBusy(true);
    try {
      const res = await api.restoreRecycledFolder(folderId);
      onVaultUpdated(res.vault);
      setConfirmPurgeFolderId(null);
      setRecycleNotice({
        text: `Ordner „${res.folderName}“ wurde samt enthaltenen Einträgen wiederhergestellt.`,
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Ordner konnte nicht wiederhergestellt werden');
    } finally {
      setRecycleBusy(false);
    }
  };

  const handleDeleteRecycledFolder = async (folderId: string, folderName: string) => {
    setActionError(null);
    setRecycleBusy(true);
    try {
      const res = await api.deleteRecycledFolder(folderId);
      onVaultUpdated(res.vault);
      setConfirmPurgeFolderId(null);
      setRecycleNotice({
        text: `Ordner „${folderName}“ wurde endgültig aus dem Papierkorb gelöscht.`,
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Endgültiges Löschen fehlgeschlagen');
    } finally {
      setRecycleBusy(false);
    }
  };

  const handleEmptyRecycleBin = async () => {
    setActionError(null);
    setRecycleBusy(true);
    try {
      const res = await api.emptyRecycleBin();
      onVaultUpdated(res.vault);
      setConfirmEmptyTrash(false);
      setSelectedEntryId(null);
      setRecycleNotice({
        text: `Papierkorb geleert (${res.deletedEntries} ${
          res.deletedEntries === 1 ? 'Eintrag' : 'Einträge'
        }${
          res.deletedFolders > 0
            ? `, ${res.deletedFolders} ${res.deletedFolders === 1 ? 'Ordner' : 'Ordner'}`
            : ''
        } endgültig entfernt).`,
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Papierkorb konnte nicht geleert werden');
    } finally {
      setRecycleBusy(false);
    }
  };

  const handleToggleFavorite = async (entry: VaultEntry) => {
    setActionError(null);
    try {
      const res = await api.updateEntry(entry.id, {
        folderId: entry.folderId,
        title: entry.title,
        username: entry.username,
        password: entry.password,
        url: entry.url,
        notes: entry.notes,
        totpSecret: entry.totpSecret,
        tags: entry.tags,
        customFields: entry.customFields,
        isFavorite: !entry.isFavorite,
      });
      onVaultUpdated(res.vault);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Aktualisierung fehlgeschlagen');
    }
  };

  const handleQuickAttachmentUpload = async (entry: VaultEntry, file: File | null) => {
    if (!file) return;
    setActionError(null);
    if (file.size > MAX_ATTACHMENT_BYTES) {
      setActionError(`Datei "${file.name}" überschreitet das Limit von 5 MB.`);
      return;
    }
    if (file.size === 0) {
      setActionError('Leere Dateien können nicht angehängt werden.');
      return;
    }
    setUploadingAttachment(true);
    try {
      const contentBase64 = await readFileAsBase64(file);
      const res = await api.uploadAttachment(entry.id, {
        name: file.name,
        contentBase64,
        protected: false,
      });
      onVaultUpdated(res.vault);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Anhang konnte nicht hochgeladen werden');
    } finally {
      setUploadingAttachment(false);
    }
  };

  const handleDeleteAttachment = async (entry: VaultEntry, filename: string) => {
    setActionError(null);
    try {
      const res = await api.deleteAttachment(entry.id, filename);
      onVaultUpdated(res.vault);
      if (previewAttachmentName === filename) {
        setPreviewAttachmentName(null);
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Anhang konnte nicht gelöscht werden');
    }
  };

  const handleDownloadAttachment = async (entry: VaultEntry, filename: string) => {
    setActionError(null);
    try {
      await api.downloadAttachment(entry.id, filename);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Download fehlgeschlagen');
    }
  };

  const handleCreateFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newFolderName.trim()) return;
    setActionError(null);
    try {
      const res = await api.createFolder(newFolderName.trim());
      onVaultUpdated(res.vault);
      onSelectFolder(res.folderId);
      setNewFolderName('');
      setNewFolderOpen(false);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Ordner konnte nicht erstellt werden');
    }
  };

  if (loading && !vault) {
    return (
      <div className="space-y-4">
        <div className="h-14 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
        <div className="grid lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 h-96 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
          <div className="lg:col-span-5 h-96 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
        </div>
      </div>
    );
  }

  const strength = selectedEntry?.password ? evaluatePasswordStrength(selectedEntry.password) : null;
  const selectedIsExpired = Boolean(
    selectedEntry?.expires && selectedEntry.expiryTime && new Date(selectedEntry.expiryTime).getTime() < Date.now()
  );
  const selectedVisibleAttachments = selectedEntry
    ? selectedEntry.attachments.filter((a) => !a.isKeeAgentSettings)
    : [];

  return (
    <div className="space-y-6">
      {/* Compact KDBX4 Vault Summary Bar */}
      {vault && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-slate-600 dark:text-slate-400">
            <div>
              <span className="text-slate-500 dark:text-slate-400">Format: </span>
              <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                KDBX {vault.meta.formatVersion}
              </span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400">KDF: </span>
              <span className="font-mono font-medium text-slate-900 dark:text-slate-100">{vault.meta.kdf}</span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400">Chiffre: </span>
              <span className="font-mono font-medium text-slate-900 dark:text-slate-100">{vault.meta.cipher}</span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400">Dateigröße: </span>
              <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                {formatBytes(vault.meta.fileSizeBytes)}
              </span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400">Einträge: </span>
              <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                {vault.meta.entryCount}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={onOpenWebDav}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
          >
            <KeyRound className="w-3.5 h-3.5" />
            <span>KDBX4-Passwort & WebDAV abrufen</span>
          </button>
        </div>
      )}

      {actionError && (
        <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md flex items-center justify-between">
          <span>{actionError}</span>
          <button type="button" onClick={() => setActionError(null)} className="text-xs underline ml-4">
            Schließen
          </button>
        </div>
      )}

      {shareNotice && (
        <div className="p-3 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md flex flex-wrap items-center justify-between gap-3">
          <span>{shareNotice}</span>
          <div className="flex items-center gap-3 shrink-0">
            <button type="button" onClick={onOpenShares} className="font-medium underline whitespace-nowrap">
              Freigaben öffnen
            </button>
            <button type="button" onClick={() => setShareNotice(null)} className="underline whitespace-nowrap">
              Schließen
            </button>
          </div>
        </div>
      )}

      {importNotice && (
        <div className="p-3 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md flex flex-wrap items-center justify-between gap-3">
          <span>{importNotice}</span>
          <button
            type="button"
            onClick={() => setImportNotice(null)}
            className="underline whitespace-nowrap shrink-0"
          >
            Schließen
          </button>
        </div>
      )}

      {recycleNotice && (
        <div className="p-3 text-xs text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 rounded-md flex flex-wrap items-center justify-between gap-3">
          <span>{recycleNotice.text}</span>
          <div className="flex items-center gap-3 shrink-0">
            {recycleNotice.undoEntryId && (
              <button
                type="button"
                disabled={recycleBusy}
                onClick={() =>
                  void handleRestoreEntry(
                    recycleNotice.undoEntryId!,
                    undefined,
                    recycleNotice.undoFolderId
                  )
                }
                className="inline-flex items-center gap-1 font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap disabled:opacity-50"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Rückgängig</span>
              </button>
            )}
            {!isRecycleBin && recycleNotice.undoEntryId && (
              <button
                type="button"
                onClick={() => onSelectFolder('trash')}
                className="font-medium text-slate-700 dark:text-slate-300 hover:underline whitespace-nowrap"
              >
                Papierkorb öffnen
              </button>
            )}
            <button
              type="button"
              onClick={() => setRecycleNotice(null)}
              className="underline whitespace-nowrap"
            >
              Schließen
            </button>
          </div>
        </div>
      )}

      {/* Search, Segmented KeePassXC Filters & Folder / Recycle Bin Controls */}
      {isRecycleBin ? (
        <div className="space-y-4">
          <div className="p-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2">
                <Trash2 className="w-4 h-4 text-slate-600 dark:text-slate-400 shrink-0" />
                <h1 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                  KDBX4-Papierkorb
                </h1>
                <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  ({recycleBinEntries.length} {recycleBinEntries.length === 1 ? 'Eintrag' : 'Einträge'}
                  {recycleBinFolders.length > 0 ? ` · ${recycleBinFolders.length} Ordner` : ''})
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Gelöschte Einträge und Ordner bleiben KeePassXC-kompatibel im Papierkorb, bis Sie sie wiederherstellen
                oder endgültig entfernen.
              </p>
            </div>

            {(recycleBinEntries.length > 0 || recycleBinFolders.length > 0) && (
              <div className="flex items-center gap-2 shrink-0">
                {confirmEmptyTrash ? (
                  <>
                    <button
                      type="button"
                      disabled={recycleBusy}
                      onClick={() => void handleEmptyRecycleBin()}
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-red-600 hover:bg-red-700 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>{recycleBusy ? 'Leere…' : 'Jetzt endgültig leeren'}</span>
                    </button>
                    <button
                      type="button"
                      disabled={recycleBusy}
                      onClick={() => setConfirmEmptyTrash(false)}
                      className="px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap"
                    >
                      Abbrechen
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    disabled={recycleBusy}
                    onClick={() => setConfirmEmptyTrash(true)}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-red-700 dark:text-red-400 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-red-50/70 dark:hover:bg-red-950/30 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>Papierkorb leeren</span>
                  </button>
                )}
              </div>
            )}
          </div>

          {recycleBinFolders.length > 0 && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Gelöschte Ordner ({recycleBinFolders.length})
                </span>
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  Wiederherstellen bringt den Ordner samt allen enthaltenen Einträgen zurück
                </span>
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {recycleBinFolders.map((delFolder) => {
                  const isConfirming = confirmPurgeFolderId === delFolder.id;
                  return (
                    <div
                      key={delFolder.id}
                      className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <Folder className="w-4 h-4 text-slate-400 shrink-0" />
                        <div className="min-w-0">
                          <div className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                            {delFolder.name}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            <span className="font-mono tabular-nums">
                              {delFolder.entryCount} {delFolder.entryCount === 1 ? 'Eintrag' : 'Einträge'}
                            </span>
                            <span aria-hidden="true"> · </span>
                            <span>Gelöscht am {formatDateTime(delFolder.deletedAt)}</span>
                          </div>
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={recycleBusy}
                          onClick={() => void handleRestoreFolder(delFolder.id)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-blue-700 dark:text-blue-400 bg-blue-50/70 dark:bg-blue-950/30 border border-blue-200 dark:border-blue-900 hover:bg-blue-100/70 dark:hover:bg-blue-950/50 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                          <span>Ordner wiederherstellen</span>
                        </button>
                        {isConfirming ? (
                          <>
                            <button
                              type="button"
                              disabled={recycleBusy}
                              onClick={() => void handleDeleteRecycledFolder(delFolder.id, delFolder.name)}
                              className="px-2.5 py-1.5 text-xs font-medium text-white bg-red-600 hover:bg-red-700 rounded-md whitespace-nowrap disabled:opacity-50"
                            >
                              Endgültig löschen
                            </button>
                            <button
                              type="button"
                              disabled={recycleBusy}
                              onClick={() => setConfirmPurgeFolderId(null)}
                              className="px-2 py-1.5 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                            >
                              Abbrechen
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            disabled={recycleBusy}
                            onClick={() => setConfirmPurgeFolderId(delFolder.id)}
                            className="p-1.5 text-slate-500 hover:text-red-600 dark:hover:text-red-400 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors"
                            title="Ordner endgültig löschen"
                            aria-label={`Ordner ${delFolder.name} endgültig löschen`}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {recycleBinEntries.length > 0 && (
            <div className="relative max-w-sm">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Im Papierkorb suchen…"
                className="w-full pl-9 pr-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
              />
            </div>
          )}
        </div>
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 flex-1 min-w-[260px]">
            <div className="relative flex-1 min-w-[220px] max-w-sm">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Titel, Attribut, Anhang, Passkey oder Tag…"
                className="w-full pl-9 pr-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
              />
            </div>

            <div className="inline-flex items-center p-1 bg-slate-200/70 dark:bg-slate-800 rounded-md overflow-x-auto max-w-full">
              {(
                [
                  ['all', 'Alle'],
                  ['favorites', 'Favoriten'],
                  ['shared', 'Geteilt'],
                  ['totp', '2FA'],
                  ['ssh', 'SSH-Keys'],
                  ['passkeys', 'Passkeys'],
                  ['attachments', 'Anhänge'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setFilterMode(key)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    filterMode === key
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-2">
            {newFolderOpen ? (
              <form onSubmit={handleCreateFolder} className="flex items-center gap-2">
                <input
                  type="text"
                  value={newFolderName}
                  onChange={(e) => setNewFolderName(e.target.value)}
                  placeholder="Ordnername"
                  autoFocus
                  className="px-2.5 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                />
                <button
                  type="submit"
                  className="px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap"
                >
                  Anlegen
                </button>
                <button
                  type="button"
                  onClick={() => setNewFolderOpen(false)}
                  className="px-2 py-1.5 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                >
                  Abbrechen
                </button>
              </form>
            ) : (
              <>
                {(() => {
                  const activeFolder =
                    selectedFolderId !== 'all'
                      ? vault?.folders.find((f) => f.id === selectedFolderId) || null
                      : null;
                  return (
                    <>
                      {activeFolder && !activeFolder.isRoot && onEditFolder && (
                        <button
                          type="button"
                          onClick={() => onEditFolder(activeFolder)}
                          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
                        >
                          <Pencil className="w-3.5 h-3.5" />
                          <span>Ordner bearbeiten</span>
                        </button>
                      )}
                      {activeFolder && !activeFolder.isRoot && onDeleteFolder && (
                        <button
                          type="button"
                          onClick={() => onDeleteFolder(activeFolder)}
                          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-red-700 dark:text-red-400 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-red-50/70 dark:hover:bg-red-950/30 rounded-md transition-colors whitespace-nowrap shrink-0"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Ordner löschen</span>
                        </button>
                      )}
                    </>
                  );
                })()}
                {currentUser.effectiveCanShare && selectedFolderId !== 'all' && (
                  <button
                    type="button"
                    onClick={() =>
                      setShareModalTarget({
                        itemType: 'folder',
                        sourceItemId: selectedFolderId,
                      })
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-blue-700 dark:text-blue-400 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-blue-50/70 dark:hover:bg-blue-950/30 rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    <Share2 className="w-3.5 h-3.5" />
                    <span>Ordner teilen</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setImportModalOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <Upload className="w-3.5 h-3.5" />
                  <span>Importieren</span>
                </button>
                {(() => {
                  const activeFolder =
                    selectedFolderId !== 'all'
                      ? vault?.folders.find((f) => f.id === selectedFolderId) || null
                      : null;
                  const canCreateSubfolder = Boolean(activeFolder && !activeFolder.isRoot);
                  return (
                    <button
                      type="button"
                      onClick={() => {
                        if (onCreateFolder) {
                          onCreateFolder(canCreateSubfolder ? activeFolder!.id : null);
                        } else {
                          setNewFolderOpen(true);
                        }
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
                    >
                      <FolderPlus className="w-3.5 h-3.5" />
                      <span>{canCreateSubfolder ? 'Unterordner' : 'Ordner'}</span>
                    </button>
                  );
                })()}
              </>
            )}
          </div>
        </div>
      )}

      {/* Active Folder Share Notice */}
      {selectedFolderShares.length > 0 && (
        <div className="px-4 py-2.5 text-xs text-blue-900 dark:text-blue-200 bg-blue-50/80 dark:bg-blue-950/30 border border-blue-200 dark:border-blue-900 rounded-md flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <Share2 className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400 shrink-0" />
            <span className="truncate">
              Dieser Ordner ist geteilt mit{' '}
              <strong className="font-medium">
                {selectedFolderShares
                  .map((s) => (s.targetType === 'group' ? `Gruppe „${s.targetName}“` : s.targetName))
                  .join(', ')}
              </strong>
            </span>
          </div>
          <button
            type="button"
            onClick={onOpenShares}
            className="font-medium text-blue-800 dark:text-blue-300 underline whitespace-nowrap shrink-0"
          >
            Freigaben verwalten
          </button>
        </div>
      )}

      {/* Master-Detail Split */}
      <div className="grid lg:grid-cols-12 gap-6 items-start">
        {/* Entry List Table */}
        <div
          className={`${
            mobileDetailOpen && selectedEntry ? 'hidden lg:block' : 'block'
          } lg:col-span-6 xl:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden`}
        >
          {filteredEntries.length === 0 ? (
            <div className="p-12 text-center space-y-3">
              {isRecycleBin ? (
                <>
                  <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    {recycleBinEntries.length === 0
                      ? recycleBinFolders.length > 0
                        ? 'Keine gelöschten Einträge im Papierkorb'
                        : 'Der Papierkorb ist leer'
                      : 'Keine passenden Einträge im Papierkorb'}
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400 max-w-sm mx-auto">
                    {recycleBinEntries.length === 0
                      ? 'Gelöschte Einträge aus Ihrem KDBX4-Tresor erscheinen hier und können jederzeit wiederhergestellt werden.'
                      : 'Passen Sie Ihren Suchbegriff an, um gelöschte Einträge zu finden.'}
                  </p>
                </>
              ) : (
                <>
                  <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    Keine passenden Tresoreinträge gefunden
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400 max-w-sm mx-auto">
                    Passen Sie den Suchbegriff oder Filter an oder legen Sie einen neuen KeePassXC-Eintrag direkt in
                    Ihrer KDBX4-Datenbank an.
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setEditingEntry(null);
                      setEditorOpen(true);
                    }}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Neuen Eintrag erstellen</span>
                  </button>
                </>
              )}
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {filteredEntries.map((entry) => {
                const isSelected = selectedEntry?.id === entry.id;
                const attCount = entry.attachments.filter((a) => !a.isKeeAgentSettings).length;
                const isExpired = Boolean(
                  entry.expires && entry.expiryTime && new Date(entry.expiryTime).getTime() < Date.now()
                );
                const directShares = sharesByEntryId.get(entry.id) || [];
                const folderChainIds = vault
                  ? [entry.folderId, ...getFolderAncestorIds(vault.folders, entry.folderId)]
                  : [entry.folderId];
                const inheritedFolderShares = folderChainIds.flatMap(
                  (fId) => sharesByFolderId.get(fId) || []
                );
                const uniqueRecipientsMap = new Map<
                  string,
                  { targetType: 'user' | 'group'; targetName: string; hasDirect: boolean; hasFolder: boolean }
                >();
                for (const s of directShares) {
                  const rKey = `${s.targetType}:${s.targetId}`;
                  uniqueRecipientsMap.set(rKey, {
                    targetType: s.targetType,
                    targetName: s.targetName,
                    hasDirect: true,
                    hasFolder: false,
                  });
                }
                for (const s of inheritedFolderShares) {
                  const rKey = `${s.targetType}:${s.targetId}`;
                  const existing = uniqueRecipientsMap.get(rKey);
                  if (existing) {
                    existing.hasFolder = true;
                  } else {
                    uniqueRecipientsMap.set(rKey, {
                      targetType: s.targetType,
                      targetName: s.targetName,
                      hasDirect: false,
                      hasFolder: true,
                    });
                  }
                }
                const uniqueRecipients = Array.from(uniqueRecipientsMap.values());
                const shareTooltip =
                  uniqueRecipients.length > 0
                    ? `Geteilt mit: ${uniqueRecipients
                        .map((r) => {
                          const label = r.targetType === 'group' ? `Gruppe ${r.targetName}` : r.targetName;
                          if (r.hasDirect && r.hasFolder) return `${label} (direkt & über Ordner)`;
                          if (r.hasFolder) return `${label} (über Ordner)`;
                          return label;
                        })
                        .join(', ')}`
                    : undefined;

                return (
                  <div
                    key={entry.id}
                    onClick={() => {
                      setSelectedEntryId(entry.id);
                      setMobileDetailOpen(true);
                    }}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedEntryId(entry.id);
                        setMobileDetailOpen(true);
                      }
                    }}
                    className={`px-4 py-3.5 sm:py-3 min-h-[56px] flex items-center justify-between gap-4 cursor-pointer transition-colors ${
                      isSelected
                        ? 'bg-blue-50/70 dark:bg-blue-950/30'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/60'
                    }`}
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                          {entry.title}
                        </span>
                        {entry.isFavorite && (
                          <Star className="w-3.5 h-3.5 text-amber-500 fill-amber-500 shrink-0" aria-label="Favorit" />
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                        <span className="truncate font-mono max-w-[180px]">{entry.username || 'Kein Benutzername'}</span>
                        <span aria-hidden="true">·</span>
                        <span className="truncate">{entry.folderName}</span>
                        {uniqueRecipients.length > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span
                              title={shareTooltip}
                              className="inline-flex items-center gap-1 text-blue-700 dark:text-blue-400 font-medium"
                            >
                              <Share2 className="w-3 h-3 shrink-0" />
                              <span>
                                {directShares.length === 0 && inheritedFolderShares.length > 0
                                  ? uniqueRecipients.length === 1
                                    ? `Ordner geteilt (${uniqueRecipients[0].targetName})`
                                    : `Ordner geteilt (${uniqueRecipients.length})`
                                  : uniqueRecipients.length === 1
                                    ? `Geteilt (${uniqueRecipients[0].targetName})`
                                    : `Geteilt (${uniqueRecipients.length})`}
                              </span>
                            </span>
                          </>
                        )}
                        {entry.totpSecret && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-blue-700 dark:text-blue-400 font-medium">2FA</span>
                          </>
                        )}
                        {entry.sshKey && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-emerald-700 dark:text-emerald-400 font-medium">SSH-Key</span>
                          </>
                        )}
                        {entry.passkey && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-indigo-700 dark:text-indigo-400 font-medium">Passkey</span>
                          </>
                        )}
                        {attCount > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums">
                              {attCount} {attCount === 1 ? 'Anhang' : 'Anhänge'}
                            </span>
                          </>
                        )}
                        {entry.customFields.length > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums">
                              {entry.customFields.length} {entry.customFields.length === 1 ? 'Attribut' : 'Attribute'}
                            </span>
                          </>
                        )}
                        {isExpired && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-red-700 dark:text-red-400 font-medium">Abgelaufen</span>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <span className="hidden sm:inline text-xs font-mono tabular-nums text-slate-400 dark:text-slate-500">
                        {formatDateTime(entry.updatedAt).split(',')[0]}
                      </span>
                      {entry.password && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void copyValue(`row-pw-${entry.id}`, entry.password);
                          }}
                          className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors"
                          title="Passwort kopieren"
                          aria-label={`Passwort für ${entry.title} kopieren`}
                        >
                          {copiedField === `row-pw-${entry.id}` ? (
                            <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                          ) : (
                            <Copy className="w-4 h-4" />
                          )}
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Detail Inspector */}
        <div
          className={`${
            mobileDetailOpen && selectedEntry ? 'block' : 'hidden lg:block'
          } lg:col-span-6 xl:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 sm:p-6`}
        >
          {mobileDetailOpen && selectedEntry && (
            <button
              type="button"
              onClick={() => setMobileDetailOpen(false)}
              className="lg:hidden mb-4 inline-flex items-center gap-1.5 px-2.5 py-2 -ml-2.5 min-h-[44px] text-xs font-medium text-blue-700 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
            >
              <ArrowLeft className="w-4 h-4 shrink-0" />
              <span>Zurück zur Eintragsliste</span>
            </button>
          )}
          {!selectedEntry ? (
            <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
              Wählen Sie links einen Eintrag aus, um Zugangsdaten, Eigenschaften, SSH-Schlüssel, Passkeys und Anhänge
              anzuzeigen.
            </div>
          ) : (
            <div className="space-y-5">
              {/* Entry Header */}
              <div className="flex items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
                <div className="min-w-0 space-y-1">
                  <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white truncate">
                    {selectedEntry.title}
                  </h2>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span>{selectedEntry.folderName}</span>
                    {selectedEntry.tags.length > 0 && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>{selectedEntry.tags.join(', ')}</span>
                      </>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-1 shrink-0">
                  {isRecycleBin ? (
                    <>
                      <button
                        type="button"
                        disabled={recycleBusy}
                        onClick={() =>
                          void handleRestoreEntry(
                            selectedEntry.id,
                            selectedEntry.title,
                            restoreTargetFolderId
                          )
                        }
                        className="p-2 text-blue-700 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/40 rounded-md transition-colors disabled:opacity-50"
                        title="Eintrag wiederherstellen"
                        aria-label="Eintrag wiederherstellen"
                      >
                        <RotateCcw className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        disabled={recycleBusy}
                        onClick={() => setConfirmPurgeEntryId(selectedEntry.id)}
                        className="p-2 text-slate-500 hover:text-red-600 dark:hover:text-red-400 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors disabled:opacity-50"
                        title="Endgültig löschen"
                        aria-label="Endgültig löschen"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </>
                  ) : (
                    <>
                      {currentUser.effectiveCanShare && (
                        <button
                          type="button"
                          onClick={() =>
                            setShareModalTarget({
                              itemType: 'entry',
                              sourceItemId: selectedEntry.id,
                            })
                          }
                          className={`p-2 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors ${
                            (sharesByEntryId.get(selectedEntry.id)?.length || 0) +
                              (sharesByFolderId.get(selectedEntry.folderId)?.length || 0) >
                            0
                              ? 'text-blue-700 dark:text-blue-400'
                              : 'text-slate-500 hover:text-blue-700 dark:hover:text-blue-400'
                          }`}
                          title="Eintrag nur-lesend teilen"
                          aria-label="Eintrag nur-lesend teilen"
                        >
                          <Share2 className="w-4 h-4" />
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleToggleFavorite(selectedEntry)}
                        className="p-2 text-slate-500 hover:text-amber-500 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                        title={selectedEntry.isFavorite ? 'Aus Favoriten entfernen' : 'Als Favorit markieren'}
                      >
                        <Star
                          className={`w-4 h-4 ${
                            selectedEntry.isFavorite ? 'text-amber-500 fill-amber-500' : ''
                          }`}
                        />
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setEditingEntry(selectedEntry);
                          setEditorOpen(true);
                        }}
                        className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-white rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                        title="Bearbeiten"
                      >
                        <Pencil className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        disabled={recycleBusy}
                        onClick={() => void handleDeleteEntry(selectedEntry, false)}
                        className="p-2 text-slate-500 hover:text-red-600 dark:hover:text-red-400 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors disabled:opacity-50"
                        title="In den Papierkorb verschieben"
                        aria-label="In den Papierkorb verschieben"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </>
                  )}
                </div>
              </div>

              {/* Recycle Bin Entry Action Bar */}
              {isRecycleBin && (
                <div className="p-3.5 bg-amber-50/70 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 rounded-md space-y-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2 text-amber-900 dark:text-amber-200">
                    <span className="font-semibold">Eintrag im Papierkorb</span>
                    {selectedEntry.deletedAt && (
                      <span className="font-mono tabular-nums text-[11px] opacity-80">
                        {formatDateTime(selectedEntry.deletedAt)}
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      value={restoreTargetFolderId}
                      onChange={(e) => setRestoreTargetFolderId(e.target.value)}
                      aria-label="Zielordner für Wiederherstellung"
                      className="flex-1 min-w-[140px] px-2.5 py-1.5 text-xs bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                    >
                      {(vault?.folders ?? []).map((f) => (
                        <option key={f.id} value={f.id}>
                          Ordner: {f.path}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      disabled={recycleBusy}
                      onClick={() =>
                        void handleRestoreEntry(
                          selectedEntry.id,
                          selectedEntry.title,
                          restoreTargetFolderId
                        )
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      <span>Wiederherstellen</span>
                    </button>
                  </div>
                  {confirmPurgeEntryId === selectedEntry.id ? (
                    <div className="pt-2 border-t border-amber-200/80 dark:border-amber-900/70 flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] text-red-700 dark:text-red-300 font-medium">
                        Unwiderruflich aus KDBX4 entfernen?
                      </span>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={recycleBusy}
                          onClick={() => void handleDeleteEntry(selectedEntry, true)}
                          className="px-2.5 py-1 text-xs font-medium text-white bg-red-600 hover:bg-red-700 rounded-md whitespace-nowrap disabled:opacity-50"
                        >
                          Endgültig löschen
                        </button>
                        <button
                          type="button"
                          disabled={recycleBusy}
                          onClick={() => setConfirmPurgeEntryId(null)}
                          className="px-2 py-1 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                        >
                          Abbrechen
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="pt-1 flex justify-end">
                      <button
                        type="button"
                        disabled={recycleBusy}
                        onClick={() => setConfirmPurgeEntryId(selectedEntry.id)}
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-red-700 dark:text-red-400 hover:underline whitespace-nowrap disabled:opacity-50"
                      >
                        <Trash2 className="w-3 h-3" />
                        <span>Endgültig löschen</span>
                      </button>
                    </div>
                  )}
                </div>
              )}

              {/* Active Shares Banner for Selected Entry */}
              {!isRecycleBin && (() => {
                const directList = sharesByEntryId.get(selectedEntry.id) || [];
                const folderList = sharesByFolderId.get(selectedEntry.folderId) || [];
                if (directList.length === 0 && folderList.length === 0) return null;

                // Group by unique recipient (targetType:targetId) so the same user/group never appears twice
                const groupedByRecipient = new Map<
                  string,
                  {
                    key: string;
                    targetType: 'user' | 'group';
                    targetName: string;
                    directShare?: OutgoingShare;
                    folderShare?: OutgoingShare;
                  }
                >();
                for (const s of directList) {
                  const key = `${s.targetType}:${s.targetId}`;
                  groupedByRecipient.set(key, {
                    key,
                    targetType: s.targetType,
                    targetName: s.targetName,
                    directShare: s,
                  });
                }
                for (const s of folderList) {
                  const key = `${s.targetType}:${s.targetId}`;
                  const existing = groupedByRecipient.get(key);
                  if (existing) {
                    existing.folderShare = s;
                  } else {
                    groupedByRecipient.set(key, {
                      key,
                      targetType: s.targetType,
                      targetName: s.targetName,
                      folderShare: s,
                    });
                  }
                }
                const recipients = Array.from(groupedByRecipient.values());

                return (
                  <div className="p-3 bg-blue-50/70 dark:bg-blue-950/30 border border-blue-200 dark:border-blue-900 rounded-md space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 font-semibold text-blue-900 dark:text-blue-200">
                        <Share2 className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400 shrink-0" />
                        <span>
                          Bereits geteilt ({recipients.length}{' '}
                          {recipients.length === 1 ? 'Empfänger' : 'Empfänger'})
                        </span>
                      </span>
                      <button
                        type="button"
                        onClick={onOpenShares}
                        className="font-medium text-blue-800 dark:text-blue-300 hover:underline whitespace-nowrap shrink-0"
                      >
                        Verwalten
                      </button>
                    </div>
                    <div className="divide-y divide-blue-200/70 dark:divide-blue-900/70">
                      {recipients.map((rec) => {
                        const primaryShare = rec.directShare ?? rec.folderShare!;
                        const totalImports =
                          (rec.directShare?.totalImports || 0) + (rec.folderShare?.totalImports || 0);
                        const scopeLabel =
                          rec.directShare && rec.folderShare
                            ? 'Direkt & über Ordner'
                            : rec.folderShare
                              ? 'Über Ordner-Freigabe'
                              : 'Direkt geteilt';

                        return (
                          <div key={rec.key} className="py-1.5 first:pt-0 last:pb-0 space-y-0.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-medium text-slate-900 dark:text-slate-100">
                                {rec.targetType === 'group' ? `Gruppe: ${rec.targetName}` : rec.targetName}
                              </span>
                              <div className="flex items-center gap-2 text-[11px] text-slate-600 dark:text-slate-400">
                                <span>
                                  {scopeLabel}
                                  {totalImports > 0 && (
                                    <>
                                      {' '}
                                      · <span className="font-mono tabular-nums">{totalImports}×</span> importiert
                                    </>
                                  )}
                                </span>
                                {currentUser.effectiveCanShare && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setShareModalTarget({
                                        itemType: primaryShare.itemType,
                                        sourceItemId: primaryShare.sourceItemId,
                                        editingShare: primaryShare,
                                      })
                                    }
                                    className="font-medium text-blue-800 dark:text-blue-300 hover:underline whitespace-nowrap"
                                  >
                                    Bearbeiten
                                  </button>
                                )}
                              </div>
                            </div>
                            <div className="text-[11px] text-slate-600 dark:text-slate-400">
                              Felder: {formatCompactShareFields(primaryShare.sharedFields)}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })()}

              {/* Expiry Banner */}
              {selectedEntry.expires && selectedEntry.expiryTime && (
                <div
                  className={`px-3 py-2 rounded-md border text-xs flex items-center justify-between gap-2 ${
                    selectedIsExpired
                      ? 'bg-red-50 dark:bg-red-950/30 border-red-200 dark:border-red-900 text-red-700 dark:text-red-300'
                      : 'bg-amber-50 dark:bg-amber-950/20 border-amber-200 dark:border-amber-900 text-amber-800 dark:text-amber-300'
                  }`}
                >
                  <span className="inline-flex items-center gap-1.5 font-medium">
                    <Clock className="w-3.5 h-3.5 shrink-0" />
                    <span>{selectedIsExpired ? 'Eintrag abgelaufen am' : 'Ablaufdatum'}</span>
                  </span>
                  <span className="font-mono tabular-nums">{formatDateTime(selectedEntry.expiryTime)}</span>
                </div>
              )}

              {/* Standard Fields */}
              <div className="space-y-3.5">
                <div className="space-y-1">
                  <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Benutzername</span>
                  <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                    <span className="text-sm font-mono text-slate-900 dark:text-slate-100 truncate">
                      {selectedEntry.username || '—'}
                    </span>
                    {selectedEntry.username && (
                      <button
                        type="button"
                        onClick={() => void copyValue('detail-user', selectedEntry.username)}
                        className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                        aria-label="Benutzername kopieren"
                      >
                        {copiedField === 'detail-user' ? (
                          <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy className="w-4 h-4" />
                        )}
                      </button>
                    )}
                  </div>
                </div>

                {selectedEntry.password && (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                        {selectedEntry.sshKey ? 'Passwort / SSH-Passphrase' : 'Passwort'}
                      </span>
                      {strength && (
                        <span
                          className={`text-xs font-medium tabular-nums ${
                            strength.tone === 'strong'
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : strength.tone === 'medium'
                                ? 'text-amber-700 dark:text-amber-400'
                                : 'text-red-700 dark:text-red-400'
                          }`}
                        >
                          {strength.label} ({strength.bits} Bit)
                        </span>
                      )}
                    </div>
                    <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                      <span className="text-sm font-mono text-slate-900 dark:text-slate-100 break-all">
                        {revealedPassword ? selectedEntry.password : '••••••••••••••••••••••••'}
                      </span>
                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          onClick={() => setRevealedPassword((v) => !v)}
                          className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                          aria-label={revealedPassword ? 'Passwort verbergen' : 'Passwort anzeigen'}
                        >
                          {revealedPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                        </button>
                        <button
                          type="button"
                          onClick={() => void copyValue('detail-pw', selectedEntry.password)}
                          className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                          aria-label="Passwort kopieren"
                        >
                          {copiedField === 'detail-pw' ? (
                            <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                          ) : (
                            <Copy className="w-4 h-4" />
                          )}
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                {liveTotp && (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                        Einmalcode (TOTP / 2FA)
                      </span>
                      <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        Gültig für {liveTotp.remainingSeconds} s
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                      <span className="text-lg font-mono font-semibold tracking-widest tabular-nums text-blue-700 dark:text-blue-400">
                        {liveTotp.code.slice(0, 3)} {liveTotp.code.slice(3)}
                      </span>
                      <button
                        type="button"
                        onClick={() => void copyValue('detail-totp', liveTotp.code)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                      >
                        {copiedField === 'detail-totp' ? (
                          <>
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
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
                )}

                {selectedEntry.url && (
                  <div className="space-y-1">
                    <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Webseite / URL</span>
                    <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                      <span className="text-xs font-mono text-slate-800 dark:text-slate-200 truncate">
                        {selectedEntry.url}
                      </span>
                      {isSafeHttpUrl(selectedEntry.url) && (
                        <a
                          href={selectedEntry.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="p-1 text-blue-700 dark:text-blue-400 hover:underline shrink-0"
                          aria-label="URL öffnen"
                        >
                          <ExternalLink className="w-4 h-4" />
                        </a>
                      )}
                    </div>
                  </div>
                )}

                {selectedEntry.notes && (
                  <div className="space-y-1">
                    <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Notizen</span>
                    <p className="text-xs text-slate-700 dark:text-slate-300 whitespace-pre-wrap leading-relaxed px-3 py-2.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                      {selectedEntry.notes}
                    </p>
                  </div>
                )}
              </div>

              {/* PASSKEY SECTION (KPEX_PASSKEY_*) */}
              {selectedEntry.passkey && (
                <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                      <Fingerprint className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                      <span>WebAuthn-Passkey (KeePassXC)</span>
                    </span>
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      {selectedEntry.passkey.backupEligible ? 'BE' : '¬BE'} ·{' '}
                      {selectedEntry.passkey.backupState ? 'BS' : '¬BS'}
                    </span>
                  </div>

                  <div className="space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                      <span className="text-slate-500 dark:text-slate-400 shrink-0">Relying Party</span>
                      <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                        {selectedEntry.passkey.relyingParty}
                      </span>
                    </div>

                    {selectedEntry.passkey.username && (
                      <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                        <span className="text-slate-500 dark:text-slate-400 shrink-0">Konto</span>
                        <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                          {selectedEntry.passkey.username}
                        </span>
                      </div>
                    )}

                    <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                      <span className="text-slate-500 dark:text-slate-400 shrink-0">Credential ID</span>
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                          {selectedEntry.passkey.credentialId}
                        </span>
                        <button
                          type="button"
                          onClick={() => void copyValue('pk-cred', selectedEntry.passkey!.credentialId)}
                          className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                          aria-label="Credential ID kopieren"
                        >
                          {copiedField === 'pk-cred' ? (
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    </div>

                    {selectedEntry.passkey.userHandle && (
                      <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                        <span className="text-slate-500 dark:text-slate-400 shrink-0">User Handle</span>
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                            {selectedEntry.passkey.userHandle}
                          </span>
                          <button
                            type="button"
                            onClick={() => void copyValue('pk-uh', selectedEntry.passkey!.userHandle)}
                            className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                            aria-label="User Handle kopieren"
                          >
                            {copiedField === 'pk-uh' ? (
                              <Check className="w-3.5 h-3.5 text-emerald-600" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </div>
                    )}

                    {selectedEntry.passkey.privateKeyPem && (
                      <div className="px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-slate-500 dark:text-slate-400">Privater Schlüssel (PKCS#8 PEM)</span>
                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              onClick={() => toggleRevealKey('pk-pem')}
                              className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                              aria-label="Passkey PEM umschalten"
                            >
                              {revealedKeys['pk-pem'] ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                            </button>
                            <button
                              type="button"
                              onClick={() => void copyValue('pk-pem', selectedEntry.passkey!.privateKeyPem)}
                              className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                              aria-label="Passkey PEM kopieren"
                            >
                              {copiedField === 'pk-pem' ? (
                                <Check className="w-3.5 h-3.5 text-emerald-600" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        </div>
                        {revealedKeys['pk-pem'] ? (
                          <pre className="text-[11px] font-mono text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre-wrap break-all">
                            {selectedEntry.passkey.privateKeyPem}
                          </pre>
                        ) : (
                          <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                            ••••• Geschützt als KPEX_PASSKEY_PRIVATE_KEY_PEM •••••
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* SSH KEY SECTION (KeePassXC SSH Agent / KeeAgent) */}
              {selectedEntry.sshKey && (
                <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                      <Terminal className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                      <span>SSH-Schlüssel (KeePassXC Agent)</span>
                    </span>
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      {selectedEntry.sshKey.attachmentName}
                    </span>
                  </div>

                  <div className="text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span>{selectedEntry.sshKey.addAtOpen ? 'Beim Öffnen laden' : 'Manuell laden'}</span>
                    <span aria-hidden="true">·</span>
                    <span>{selectedEntry.sshKey.removeAtClose ? 'Beim Sperren entfernen' : 'Im Agent behalten'}</span>
                    {selectedEntry.sshKey.confirmUse && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>Bestätigung erforderlich</span>
                      </>
                    )}
                  </div>

                  {selectedEntry.sshKey.fingerprint && (
                    <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-xs">
                      <span className="text-slate-500 dark:text-slate-400 shrink-0">Fingerabdruck</span>
                      <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                        {selectedEntry.sshKey.fingerprint}
                      </span>
                    </div>
                  )}

                  {selectedEntry.sshKey.publicKey && (
                    <div className="px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs text-slate-500 dark:text-slate-400">
                          Öffentlicher Schlüssel (authorized_keys)
                        </span>
                        <button
                          type="button"
                          onClick={() => void copyValue('ssh-pub', selectedEntry.sshKey!.publicKey)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                        >
                          {copiedField === 'ssh-pub' ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-emerald-600" />
                              <span>Kopiert</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5" />
                              <span>Public Key kopieren</span>
                            </>
                          )}
                        </button>
                      </div>
                      <p className="text-[11px] font-mono text-slate-800 dark:text-slate-200 break-all line-clamp-2">
                        {selectedEntry.sshKey.publicKey}
                      </p>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        void handleDownloadAttachment(selectedEntry, selectedEntry.sshKey!.attachmentName)
                      }
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-md whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Private Key laden</span>
                    </button>
                    {selectedEntry.attachments.some(
                      (a) => a.name === `${selectedEntry.sshKey!.attachmentName}.pub`
                    ) && (
                      <button
                        type="button"
                        onClick={() =>
                          void handleDownloadAttachment(
                            selectedEntry,
                            `${selectedEntry.sshKey!.attachmentName}.pub`
                          )
                        }
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-md whitespace-nowrap"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>.pub laden</span>
                      </button>
                    )}
                  </div>
                </div>
              )}

              {/* CUSTOM FIELDS (ZUSÄTZLICHE EIGENSCHAFTEN) */}
              {selectedEntry.customFields.length > 0 && (
                <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                  <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Zusätzliche Eigenschaften ({selectedEntry.customFields.length})
                  </span>
                  <div className="space-y-2">
                    {selectedEntry.customFields.map((cf, idx) => {
                      const fieldKey = `cf-${idx}-${cf.key}`;
                      const isShown = !cf.protected || Boolean(revealedKeys[fieldKey]);
                      return (
                        <div
                          key={fieldKey}
                          className="flex items-center justify-between gap-2 text-xs px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md"
                        >
                          <span className="font-medium text-slate-600 dark:text-slate-400 shrink-0">{cf.key}</span>
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                              {isShown ? cf.value : '••••••••••••'}
                            </span>
                            {cf.protected && (
                              <button
                                type="button"
                                onClick={() => toggleRevealKey(fieldKey)}
                                className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                                aria-label={`${cf.key} anzeigen oder verbergen`}
                              >
                                {isShown ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => void copyValue(fieldKey, cf.value)}
                              className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                              aria-label={`${cf.key} kopieren`}
                            >
                              {copiedField === fieldKey ? (
                                <Check className="w-3.5 h-3.5 text-emerald-600" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* ATTACHMENTS (KDBX4 BINARIES) */}
              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                    <Paperclip className="w-3.5 h-3.5 text-slate-500" />
                    <span>Anhänge ({selectedVisibleAttachments.length})</span>
                  </span>
                  {!isRecycleBin && (
                    <div>
                      <input
                        ref={quickUploadRef}
                        type="file"
                        className="hidden"
                        onChange={(e) => {
                          void handleQuickAttachmentUpload(selectedEntry, e.target.files?.[0] || null);
                          e.target.value = '';
                        }}
                      />
                      <button
                        type="button"
                        disabled={uploadingAttachment}
                        onClick={() => quickUploadRef.current?.click()}
                        className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline disabled:opacity-50 whitespace-nowrap"
                      >
                        <Upload className="w-3.5 h-3.5" />
                        <span>{uploadingAttachment ? 'Lädt hoch…' : 'Datei anhängen'}</span>
                      </button>
                    </div>
                  )}
                </div>

                {selectedVisibleAttachments.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Keine Dateianhänge gespeichert. Dateien werden verschlüsselt in Ihrer KDBX4-Datei abgelegt.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {selectedVisibleAttachments.map((att) => {
                      const isPreviewOpen = previewAttachmentName === att.name;
                      return (
                        <div
                          key={att.name}
                          className="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden"
                        >
                          <div className="px-3 py-2 flex items-center justify-between gap-2">
                            <div className="min-w-0">
                              <div className="text-xs font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                                {att.name}
                              </div>
                              <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                                <span>{formatBytes(att.sizeBytes)}</span>
                                {att.isProtected && (
                                  <>
                                    <span aria-hidden="true">·</span>
                                    <span>Geschützt</span>
                                  </>
                                )}
                              </div>
                            </div>
                            <div className="flex items-center gap-1 shrink-0">
                              {att.textPreview && (
                                <button
                                  type="button"
                                  onClick={() => setPreviewAttachmentName(isPreviewOpen ? null : att.name)}
                                  className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-white rounded"
                                  title="Textvorschau"
                                  aria-label={`Vorschau für ${att.name}`}
                                >
                                  <FileText className="w-3.5 h-3.5" />
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => void handleDownloadAttachment(selectedEntry, att.name)}
                                className="p-1.5 text-slate-500 hover:text-blue-700 dark:hover:text-blue-400 rounded"
                                title="Herunterladen"
                                aria-label={`${att.name} herunterladen`}
                              >
                                <Download className="w-3.5 h-3.5" />
                              </button>
                              {!isRecycleBin && (
                                <button
                                  type="button"
                                  onClick={() => void handleDeleteAttachment(selectedEntry, att.name)}
                                  className="p-1.5 text-slate-500 hover:text-red-600 dark:hover:text-red-400 rounded"
                                  title="Anhang entfernen"
                                  aria-label={`${att.name} löschen`}
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </button>
                              )}
                            </div>
                          </div>
                          {isPreviewOpen && att.textPreview && (
                            <pre className="px-3 py-2 border-t border-slate-200 dark:border-slate-800 text-[11px] font-mono text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-900 overflow-x-auto max-h-48 whitespace-pre-wrap break-all">
                              {att.textPreview}
                            </pre>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* HISTORY SECTION (KEEPASSXC VERLAUF) */}
              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                <button
                  type="button"
                  onClick={() => setShowHistorySection((v) => !v)}
                  className="w-full flex items-center justify-between text-xs font-semibold text-slate-900 dark:text-slate-100 hover:text-blue-700 dark:hover:text-blue-400 transition-colors"
                >
                  <span className="inline-flex items-center gap-1.5">
                    {showHistorySection ? (
                      <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
                    ) : (
                      <ChevronRight className="w-3.5 h-3.5 text-slate-500" />
                    )}
                    <History className="w-3.5 h-3.5 text-slate-500" />
                    <span>Verlauf</span>
                  </span>
                  <span className="font-mono tabular-nums text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    {selectedEntry.historyCount} {selectedEntry.historyCount === 1 ? 'Version' : 'Versionen'}
                  </span>
                </button>

                {showHistorySection && (
                  <EntryHistoryPanel
                    entry={selectedEntry}
                    readOnly={isRecycleBin}
                    compact
                    onVaultUpdated={(updatedVault, message) => {
                      onVaultUpdated(updatedVault);
                      if (message) {
                        setRecycleNotice({ text: message });
                      }
                    }}
                  />
                )}
              </div>

              {/* AUTO-TYPE & URL-OVERRIDE COLLAPSIBLE */}
              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
                <button
                  type="button"
                  onClick={() => setShowAdvancedDetails((v) => !v)}
                  className="w-full flex items-center justify-between text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
                >
                  <span className="inline-flex items-center gap-1.5">
                    {showAdvancedDetails ? (
                      <ChevronDown className="w-3.5 h-3.5" />
                    ) : (
                      <ChevronRight className="w-3.5 h-3.5" />
                    )}
                    <span>Auto-Type & URL-Override</span>
                  </span>
                  <span className="font-mono tabular-nums text-[11px]">
                    {selectedEntry.autoType.enabled ? 'Auto-Type aktiv' : 'Auto-Type aus'}
                  </span>
                </button>

                {showAdvancedDetails && (
                  <div className="pt-2 space-y-3 text-xs">
                    <div className="px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500 dark:text-slate-400">Auto-Type Sequenz</span>
                        <span className="font-mono text-slate-900 dark:text-slate-100">
                          {selectedEntry.autoType.defaultSequence || 'Standard (Gruppe)'}
                        </span>
                      </div>
                      {selectedEntry.autoType.items.map((item, idx) => (
                        <div key={idx} className="flex items-center justify-between gap-2 text-[11px] font-mono">
                          <span className="text-slate-500 dark:text-slate-400 truncate">{item.window}</span>
                          <span className="text-slate-800 dark:text-slate-200 truncate">{item.keystrokeSequence}</span>
                        </div>
                      ))}
                      {selectedEntry.overrideUrl && (
                        <div className="flex items-center justify-between gap-2 pt-1 border-t border-slate-200 dark:border-slate-800">
                          <span className="text-slate-500 dark:text-slate-400">Override URL</span>
                          <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                            {selectedEntry.overrideUrl}
                          </span>
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                <span>Erstellt: {formatDateTime(selectedEntry.createdAt)}</span>
                <span>Geändert: {formatDateTime(selectedEntry.updatedAt)}</span>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Tabbed KeePassXC Entry Editor Modal */}
      {editorOpen && vault && (
        <EntryEditorModal
          folders={vault.folders}
          defaultFolderId={defaultPersonalFolderId}
          editingEntry={editingEntry}
          onClose={() => setEditorOpen(false)}
          onSaved={(entryId, updatedVault) => {
            onVaultUpdated(updatedVault);
            setSelectedEntryId(entryId);
            setEditorOpen(false);
          }}
          onHistoryUpdated={(updatedVault, message, action) => {
            onVaultUpdated(updatedVault);
            if (message) {
              setRecycleNotice({ text: message });
            }
            if (action === 'restore') {
              setEditorOpen(false);
            } else if (editingEntry) {
              const refreshed = updatedVault.entries.find((e) => e.id === editingEntry.id) || null;
              setEditingEntry(refreshed);
            }
          }}
        />
      )}

      {/* Read-only Share Modal */}
      {shareModalTarget && vault && (
        <ShareItemModal
          vault={vault}
          initialItemType={shareModalTarget.itemType}
          initialSourceItemId={shareModalTarget.sourceItemId}
          editingShare={shareModalTarget.editingShare ?? null}
          existingShares={outgoingShares}
          onClose={() => setShareModalTarget(null)}
          onShared={(summary) => {
            setShareModalTarget(null);
            setShareNotice(summary);
            onSharesChanged();
          }}
        />
      )}

      {/* Multi-Format & External KeePass (.kdbx) Import Modal */}
      {importModalOpen && vault && (
        <ImportVaultModal
          folders={vault.folders}
          onClose={() => setImportModalOpen(false)}
          onImported={(result) => {
            onVaultUpdated(result.vault);
            setImportModalOpen(false);
            const dupPart =
              result.skippedDuplicates > 0
                ? ` (${result.skippedDuplicates} Duplikate übersprungen)`
                : '';
            const folderPart =
              result.createdFolders.length > 0
                ? ` · ${result.createdFolders.length} neue Ordner angelegt`
                : '';
            setImportNotice(
              `${result.importedCount} ${
                result.importedCount === 1 ? 'Eintrag' : 'Einträge'
              } aus ${result.detectedFormatLabel} in Ihren KDBX4-Tresor importiert${dupPart}${folderPart}.`
            );
          }}
        />
      )}
    </div>
  );
}
