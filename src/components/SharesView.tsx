import React, { useCallback, useEffect, useState } from 'react';
import {
  Check,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileDown,
  Fingerprint,
  Folder,
  KeyRound,
  Paperclip,
  RefreshCw,
  Share2,
  SlidersHorizontal,
  Terminal,
  Trash2,
  User,
  Users,
} from 'lucide-react';
import { api } from '../api';
import type {
  IncomingShare,
  OutgoingShare,
  PublicUser,
  ShareFieldOptions,
  VaultEntry,
  VaultPayload,
} from '../types';
import { computeTotpCode, formatBytes, formatDateTime, isSafeHttpUrl } from '../utils/password';
import { RevokeShareModal } from './RevokeShareModal';
import { ShareItemModal } from './ShareItemModal';

function formatSharedFieldsSummary(fields?: ShareFieldOptions): string {
  if (!fields) return 'Nur Benutzername, Passwort & URL';
  const extras: string[] = [];
  if (fields.includeNotes) extras.push('Notizen');
  if (fields.includeTotp) extras.push('2FA');
  if (fields.includeCustomFields) {
    if (fields.selectedCustomFieldKeys && fields.selectedCustomFieldKeys.length > 0) {
      extras.push(
        `${fields.selectedCustomFieldKeys.length} ${
          fields.selectedCustomFieldKeys.length === 1 ? 'Attribut' : 'Attribute'
        }`
      );
    } else {
      extras.push('Attribute');
    }
  }
  if (fields.includeAttachments) {
    if (fields.selectedAttachmentNames && fields.selectedAttachmentNames.length > 0) {
      extras.push(
        `${fields.selectedAttachmentNames.length} ${
          fields.selectedAttachmentNames.length === 1 ? 'Anhang' : 'Anhänge'
        }`
      );
    } else {
      extras.push('Anhänge');
    }
  }
  if (fields.includeSshKey) extras.push('SSH-Key');
  if (fields.includePasskey) extras.push('Passkey');
  if (fields.includeMeta) extras.push('Tags/Ablauf');

  if (extras.length === 0) {
    return 'Nur Benutzername, Passwort & URL';
  }
  return `Standard + ${extras.join(', ')}`;
}

interface SharesViewProps {
  currentUser: PublicUser;
  vault: VaultPayload | null;
  onVaultUpdated: (vault: VaultPayload) => void;
  onSharesChanged?: () => void;
  onOpenVault: () => void;
}

type SharesTab = 'incoming' | 'outgoing';

export function SharesView({
  currentUser,
  vault,
  onVaultUpdated,
  onSharesChanged,
  onOpenVault,
}: SharesViewProps) {
  const [tab, setTab] = useState<SharesTab>('incoming');
  const [canShare, setCanShare] = useState<boolean>(currentUser.effectiveCanShare);
  const [incoming, setIncoming] = useState<IncomingShare[]>([]);
  const [outgoing, setOutgoing] = useState<OutgoingShare[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ text: string; showVaultLink?: boolean } | null>(null);

  const [selectedShareId, setSelectedShareId] = useState<string | null>(null);
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [targetFolderChoice, setTargetFolderChoice] = useState<string>('__auto__');
  const [importingKey, setImportingKey] = useState<string | null>(null);
  const [revokingShareTarget, setRevokingShareTarget] = useState<OutgoingShare | null>(null);

  const [revealedPassword, setRevealedPassword] = useState(false);
  const [revealedCustomKeys, setRevealedCustomKeys] = useState<Record<string, boolean>>({});
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [totpTick, setTotpTick] = useState(0);
  const [shareModalOpen, setShareModalOpen] = useState(false);
  const [editingOutgoingShare, setEditingOutgoingShare] = useState<OutgoingShare | null>(null);

  useEffect(() => {
    const id = window.setInterval(() => setTotpTick((t) => t + 1), 1000);
    return () => window.clearInterval(id);
  }, []);

  const loadShares = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getShares();
      setCanShare(data.canShare);
      setIncoming(data.incoming);
      setOutgoing(data.outgoing);
      setSelectedShareId((prev) => {
        if (prev && data.incoming.some((s) => s.id === prev)) return prev;
        return data.incoming[0]?.id || null;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Freigaben konnten nicht geladen werden');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadShares();
  }, [loadShares]);

  const selectedShare = incoming.find((s) => s.id === selectedShareId) || incoming[0] || null;

  useEffect(() => {
    setRevealedPassword(false);
    setRevealedCustomKeys({});
    setTargetFolderChoice('__auto__');
    if (selectedShare && selectedShare.entries.length > 0) {
      setSelectedEntryId(selectedShare.entries[0].id);
    } else {
      setSelectedEntryId(null);
    }
  }, [selectedShare?.id]);

  const selectedEntry: VaultEntry | null =
    selectedShare?.entries.find((e) => e.id === selectedEntryId) || selectedShare?.entries[0] || null;

  useEffect(() => {
    setRevealedPassword(false);
    setRevealedCustomKeys({});
  }, [selectedEntry?.id]);

  const copyValue = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(key);
      window.setTimeout(() => {
        setCopiedField((curr) => (curr === key ? null : curr));
      }, 1800);
    } catch {
      setError('Kopieren in die Zwischenablage fehlgeschlagen');
    }
  };

  const handleImport = async (share: IncomingShare, specificEntryId?: string) => {
    const key = specificEntryId ? `${share.id}:${specificEntryId}` : `${share.id}:all`;
    setImportingKey(key);
    setError(null);
    try {
      const res = await api.importShare(share.id, {
        entryId: specificEntryId,
        targetFolderId: targetFolderChoice !== '__auto__' ? targetFolderChoice : undefined,
      });
      onVaultUpdated(res.vault);
      setIncoming((prev) =>
        prev.map((item) =>
          item.id === share.id
            ? { ...item, importCount: res.importCount, lastImportedAt: res.lastImportedAt }
            : item
        )
      );
      setNotice({
        text:
          res.importedCount === 1
            ? `1 Eintrag wurde einmalig in Ihren KDBX4-Tresor (Ordner „${res.targetFolderName}“) importiert. Es findet keine automatische Synchronisation statt.`
            : `${res.importedCount} Einträge wurden einmalig in Ihren KDBX4-Tresor (Ordner „${res.targetFolderName}“) importiert. Es findet keine automatische Synchronisation statt.`,
        showVaultLink: true,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Einmaliger Import fehlgeschlagen');
    } finally {
      setImportingKey(null);
    }
  };

  const handleShareRevoked = (result: { skipped: boolean; rotatedItemsCount: number; vault?: VaultPayload }, share: OutgoingShare) => {
    setRevokingShareTarget(null);
    setOutgoing((prev) => prev.filter((s) => s.id !== share.id));
    onSharesChanged?.();
    if (result.vault) {
      onVaultUpdated(result.vault);
    }
    if (result.rotatedItemsCount > 0 && !result.skipped) {
      setNotice({
        text: `Freigabe „${share.sourceLabel}“ für ${share.targetName} widerrufen und ${result.rotatedItemsCount} geteilte geschützte ${
          result.rotatedItemsCount === 1 ? 'Element' : 'Elemente'
        } im KDBX4-Tresor geändert.`,
        showVaultLink: true,
      });
    } else if (result.rotatedItemsCount > 0 && result.skipped) {
      setNotice({
        text: `Freigabe „${share.sourceLabel}“ widerrufen (${result.rotatedItemsCount} geschützte Elemente geändert, übrige auf eigenen Wunsch übersprungen).`,
        showVaultLink: true,
      });
    } else if (result.skipped) {
      setNotice({
        text: `Freigabe „${share.sourceLabel}“ für ${share.targetName} wurde ohne Änderung der geteilten geschützten Daten widerrufen — bitte denken Sie an eine manuelle Rotation.`,
      });
    } else {
      setNotice({
        text: `Freigabe „${share.sourceLabel}“ für ${share.targetName} wurde widerrufen.`,
      });
    }
  };

  const handleDownloadSharedAttachment = async (shareId: string, entryId: string, filename: string) => {
    setError(null);
    try {
      await api.downloadSharedAttachment(shareId, entryId, filename);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Anhang konnte nicht heruntergeladen werden');
    }
  };

  const totp = selectedEntry?.totpSecret ? computeTotpCode(selectedEntry.totpSecret) : null;
  void totpTick;

  const visibleAttachments = selectedEntry
    ? selectedEntry.attachments.filter((a) => !a.isKeeAgentSettings)
    : [];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="font-display text-xl font-semibold text-slate-900 dark:text-white tracking-tight">
            Freigaben
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400 max-w-2xl">
            Geteilte Einträge und Ordner werden ausschließlich hier im Webinterface nur-lesend angezeigt und niemals
            automatisch in Ihre KDBX4-Datei geschrieben. Bei Bedarf können Sie Einträge einmalig in Ihren Tresor
            importieren.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadShares()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Aktualisieren</span>
          </button>

          {canShare && vault && (
            <button
              type="button"
              onClick={() => setShareModalOpen(true)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Share2 className="w-3.5 h-3.5" />
              <span>Eintrag / Ordner teilen</span>
            </button>
          )}
        </div>
      </div>

      {!canShare && (
        <div className="px-4 py-3 text-xs text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md">
          Sie können eingehende Freigaben einsehen und einmalig importieren. Um selbst Einträge oder Ordner zu teilen,
          benötigen Sie ein Benutzer- oder Gruppen-Freigaberecht durch einen Administrator.
        </div>
      )}

      {error && (
        <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md flex items-center justify-between gap-4">
          <span>{error}</span>
          <button type="button" onClick={() => setError(null)} className="underline whitespace-nowrap shrink-0">
            Schließen
          </button>
        </div>
      )}

      {notice && (
        <div className="p-3.5 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md flex flex-wrap items-center justify-between gap-3">
          <span>{notice.text}</span>
          <div className="flex items-center gap-3 shrink-0">
            {notice.showVaultLink && (
              <button
                type="button"
                onClick={onOpenVault}
                className="font-medium underline text-emerald-900 dark:text-emerald-100 whitespace-nowrap"
              >
                Im Tresor öffnen
              </button>
            )}
            <button
              type="button"
              onClick={() => setNotice(null)}
              className="underline whitespace-nowrap"
            >
              Schließen
            </button>
          </div>
        </div>
      )}

      {/* Segmented Tabs */}
      <div className="inline-flex items-center p-1 bg-slate-200/70 dark:bg-slate-800 rounded-md">
        <button
          type="button"
          onClick={() => setTab('incoming')}
          className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
            tab === 'incoming'
              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          Mit mir geteilt ({incoming.length})
        </button>
        <button
          type="button"
          onClick={() => setTab('outgoing')}
          className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
            tab === 'outgoing'
              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          Von mir geteilt ({outgoing.length})
        </button>
      </div>

      {/* INCOMING SHARES */}
      {tab === 'incoming' && (
        <>
          {loading && incoming.length === 0 ? (
            <div className="h-64 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
          ) : incoming.length === 0 ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-12 text-center space-y-2">
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Aktuell wurden keine Einträge oder Ordner mit Ihnen geteilt
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                Sobald ein Benutzer oder Teamkollege einen Eintrag oder Ordner direkt mit Ihnen oder einer Ihrer
                Gruppen teilt, erscheint dieser hier zur Nur-Lese-Ansicht und zum manuellen Einmal-Import.
              </p>
            </div>
          ) : (
            <div className="grid lg:grid-cols-12 gap-6 items-start">
              {/* Left Share List */}
              <div className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800 overflow-hidden">
                {incoming.map((share) => {
                  const isSel = selectedShare?.id === share.id;
                  return (
                    <button
                      key={share.id}
                      type="button"
                      onClick={() => setSelectedShareId(share.id)}
                      className={`w-full text-left px-4 py-3.5 transition-colors space-y-1.5 ${
                        isSel
                          ? 'bg-blue-50/70 dark:bg-blue-950/30'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/60'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="flex items-center gap-2 min-w-0">
                          {share.itemType === 'folder' ? (
                            <Folder className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
                          ) : (
                            <KeyRound className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0" />
                          )}
                          <span className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                            {share.sourceLabel}
                          </span>
                        </span>
                        <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                          {share.itemType === 'folder'
                            ? `${share.entries.length} ${share.entries.length === 1 ? 'Eintrag' : 'Einträge'}`
                            : 'Eintrag'}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                        <span>Von {share.ownerDisplayName}</span>
                        <span aria-hidden="true">·</span>
                        <span>
                          {share.targetType === 'group' ? `Gruppe: ${share.targetName}` : 'Direkte Freigabe'}
                        </span>
                        {share.importCount > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-emerald-700 dark:text-emerald-400 font-medium font-mono tabular-nums">
                              Importiert ({share.importCount}×)
                            </span>
                          </>
                        )}
                      </div>

                      {!share.sourceAvailable && (
                        <div className="text-[11px] text-red-700 dark:text-red-400 font-medium">
                          Quelle im Tresor des Eigentümers nicht mehr vorhanden
                        </div>
                      )}
                    </button>
                  );
                })}
              </div>

              {/* Right Read-Only Inspector + Manual One-Time Import */}
              <div className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
                {!selectedShare ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400 py-8 text-center">
                    Wählen Sie links eine Freigabe aus.
                  </p>
                ) : (
                  <>
                    {/* Share Header */}
                    <div className="pb-4 border-b border-slate-200 dark:border-slate-800 space-y-2">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 space-y-1">
                          <div className="flex items-center gap-2">
                            {selectedShare.itemType === 'folder' ? (
                              <Folder className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
                            ) : (
                              <KeyRound className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
                            )}
                            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white truncate">
                              {selectedShare.sourceLabel}
                            </h2>
                          </div>
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                            <span>
                              Geteilt von{' '}
                              <span className="text-slate-800 dark:text-slate-200 font-medium">
                                {selectedShare.ownerDisplayName}
                              </span>{' '}
                              <span className="font-mono">({selectedShare.ownerUsername})</span>
                            </span>
                            <span aria-hidden="true">·</span>
                            <span>
                              {selectedShare.targetType === 'group'
                                ? `Über Gruppe „${selectedShare.targetName}“`
                                : 'Direkt an Sie'}
                            </span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums">
                              {formatDateTime(selectedShare.createdAt)}
                            </span>
                          </div>
                        </div>

                        <div className="text-xs text-right text-slate-500 dark:text-slate-400 shrink-0">
                          {selectedShare.importCount > 0 && selectedShare.lastImportedAt ? (
                            <div className="text-emerald-700 dark:text-emerald-400 font-medium">
                              Manuell importiert ({selectedShare.importCount}×)
                              <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 font-normal">
                                Zuletzt: {formatDateTime(selectedShare.lastImportedAt)}
                              </div>
                            </div>
                          ) : (
                            <span>Noch nicht importiert</span>
                          )}
                        </div>
                      </div>

                      <div className="text-xs text-slate-600 dark:text-slate-400">
                        <span className="font-medium text-slate-700 dark:text-slate-300">Freigegebene Felder:</span>{' '}
                        {formatSharedFieldsSummary(selectedShare.sharedFields)}
                      </div>

                      {selectedShare.note && (
                        <p className="text-xs text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md px-3 py-2">
                          Hinweis: {selectedShare.note}
                        </p>
                      )}
                    </div>

                    {/* Manual One-Time Import Bar */}
                    {selectedShare.sourceAvailable && selectedShare.entries.length > 0 ? (
                      <div className="p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-3">
                        <div className="flex flex-col sm:flex-row sm:items-center gap-3">
                          <label className="flex-1 min-w-0 space-y-1">
                            <span className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                              Zielordner in Ihrer eigenen KDBX4-Datei
                            </span>
                            <select
                              value={targetFolderChoice}
                              onChange={(e) => setTargetFolderChoice(e.target.value)}
                              className="w-full px-2.5 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                            >
                              <option value="__auto__">
                                {selectedShare.itemType === 'folder'
                                  ? `Standard: Ordner „Import: ${selectedShare.sourceLabel}“`
                                  : 'Standard: Ordner „Freigaben-Import“'}
                              </option>
                              {vault?.folders.map((folder) => (
                                <option key={folder.id} value={folder.id}>
                                  Bestehender Ordner: {folder.path}
                                </option>
                              ))}
                            </select>
                          </label>

                          <button
                            type="button"
                            disabled={importingKey !== null}
                            onClick={() => void handleImport(selectedShare)}
                            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0 sm:self-end"
                          >
                            <FileDown className="w-3.5 h-3.5" />
                            <span>
                              {importingKey === `${selectedShare.id}:all`
                                ? 'Importiert…'
                                : selectedShare.itemType === 'folder'
                                  ? selectedShare.importCount > 0
                                    ? `Erneut alle ${selectedShare.entries.length} Einträge importieren`
                                    : `Alle ${selectedShare.entries.length} Einträge einmalig importieren`
                                  : selectedShare.importCount > 0
                                    ? 'Erneut in meinen Tresor importieren'
                                    : 'Einmalig in meinen Tresor importieren'}
                            </span>
                          </button>
                        </div>

                        <p className="text-[11px] text-slate-500 dark:text-slate-400">
                          Einmalige Kopie ohne Automatismus: Nach dem Import gehören die kopierten Einträge vollständig
                          zu Ihrer eigenen KDBX4-Datei. Wenn Sie sie dort oder in KeePassXC löschen, bleiben sie
                          gelöscht, bis Sie hier erneut auf Importieren klicken.
                        </p>
                      </div>
                    ) : (
                      <div className="p-4 text-xs text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                        {selectedShare.sourceAvailable
                          ? 'Dieser freigegebene Ordner enthält derzeit keine Einträge.'
                          : 'Der freigegebene Eintrag oder Ordner wurde im Tresor des Eigentümers entfernt und kann nicht mehr angezeigt oder importiert werden.'}
                      </div>
                    )}

                    {/* Folder Entries List (if folder share) */}
                    {selectedShare.itemType === 'folder' && selectedShare.entries.length > 0 && (
                      <div className="space-y-2">
                        <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                          Einträge im freigegebenen Ordner ({selectedShare.entries.length})
                        </div>
                        <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
                          {selectedShare.entries.map((entry) => {
                            const isEntrySel = selectedEntry?.id === entry.id;
                            const entryAttCount = entry.attachments.filter((a) => !a.isKeeAgentSettings).length;
                            return (
                              <div
                                key={entry.id}
                                onClick={() => setSelectedEntryId(entry.id)}
                                role="button"
                                tabIndex={0}
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter' || e.key === ' ') {
                                    e.preventDefault();
                                    setSelectedEntryId(entry.id);
                                  }
                                }}
                                className={`px-3.5 py-2.5 flex items-center justify-between gap-3 cursor-pointer transition-colors ${
                                  isEntrySel
                                    ? 'bg-blue-50/70 dark:bg-blue-950/30'
                                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                                }`}
                              >
                                <div className="min-w-0">
                                  <div className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                                    {entry.title}
                                  </div>
                                  <div className="flex flex-wrap items-center gap-x-2 text-[11px] text-slate-500 dark:text-slate-400">
                                    <span className="font-mono truncate max-w-[180px]">
                                      {entry.username || 'Kein Benutzername'}
                                    </span>
                                    {entry.totpSecret && (
                                      <>
                                        <span aria-hidden="true">·</span>
                                        <span className="text-blue-700 dark:text-blue-400 font-medium">2FA</span>
                                      </>
                                    )}
                                    {entry.sshKey && (
                                      <>
                                        <span aria-hidden="true">·</span>
                                        <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                                          SSH-Key
                                        </span>
                                      </>
                                    )}
                                    {entry.passkey && (
                                      <>
                                        <span aria-hidden="true">·</span>
                                        <span className="text-indigo-700 dark:text-indigo-400 font-medium">
                                          Passkey
                                        </span>
                                      </>
                                    )}
                                    {entryAttCount > 0 && (
                                      <>
                                        <span aria-hidden="true">·</span>
                                        <span className="font-mono tabular-nums">
                                          {entryAttCount} {entryAttCount === 1 ? 'Anhang' : 'Anhänge'}
                                        </span>
                                      </>
                                    )}
                                  </div>
                                </div>

                                <button
                                  type="button"
                                  disabled={importingKey !== null}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void handleImport(selectedShare, entry.id);
                                  }}
                                  className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-blue-700 dark:text-blue-400 border border-blue-200 dark:border-blue-900 hover:bg-blue-50 dark:hover:bg-blue-950/50 rounded transition-colors whitespace-nowrap shrink-0"
                                >
                                  <FileDown className="w-3 h-3" />
                                  <span>
                                    {importingKey === `${selectedShare.id}:${entry.id}`
                                      ? 'Import…'
                                      : 'Einzeln importieren'}
                                  </span>
                                </button>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {/* Selected Entry Read-Only Details */}
                    {selectedEntry && (
                      <div className="space-y-4 pt-2 border-t border-slate-200 dark:border-slate-800">
                        <div className="flex items-center justify-between gap-2">
                          <h3 className="text-sm font-semibold text-slate-900 dark:text-white truncate">
                            {selectedShare.itemType === 'folder'
                              ? `Vorschau (Nur-Lese): ${selectedEntry.title}`
                              : 'Freigegebene Zugangsdaten (Nur-Lese)'}
                          </h3>
                          {selectedEntry.tags.length > 0 && (
                            <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                              {selectedEntry.tags.join(', ')}
                            </span>
                          )}
                        </div>

                        {selectedEntry.expires && selectedEntry.expiryTime && (
                          <div className="px-3 py-2 rounded-md border bg-amber-50 dark:bg-amber-950/20 border-amber-200 dark:border-amber-900 text-amber-800 dark:text-amber-300 text-xs flex items-center justify-between gap-2">
                            <span className="inline-flex items-center gap-1.5 font-medium">
                              <Clock className="w-3.5 h-3.5 shrink-0" />
                              <span>Ablaufdatum</span>
                            </span>
                            <span className="font-mono tabular-nums">{formatDateTime(selectedEntry.expiryTime)}</span>
                          </div>
                        )}

                        <div className="space-y-3">
                          <div className="space-y-1">
                            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Benutzername</span>
                            <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                              <span className="text-sm font-mono text-slate-900 dark:text-slate-100 truncate">
                                {selectedEntry.username || '—'}
                              </span>
                              {selectedEntry.username && (
                                <button
                                  type="button"
                                  onClick={() => void copyValue('share-user', selectedEntry.username)}
                                  className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                                  aria-label="Benutzername kopieren"
                                >
                                  {copiedField === 'share-user' ? (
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
                              <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Passwort</span>
                              <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                                <span className="text-sm font-mono text-slate-900 dark:text-slate-100 truncate">
                                  {revealedPassword ? selectedEntry.password : '••••••••••••••••••••'}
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
                                    onClick={() => void copyValue('share-pw', selectedEntry.password)}
                                    className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                                    aria-label="Passwort kopieren"
                                  >
                                    {copiedField === 'share-pw' ? (
                                      <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                                    ) : (
                                      <Copy className="w-4 h-4" />
                                    )}
                                  </button>
                                </div>
                              </div>
                            </div>
                          )}

                          {totp && (
                            <div className="space-y-1">
                              <div className="flex items-center justify-between text-xs">
                                <span className="font-medium text-slate-500 dark:text-slate-400">2FA / TOTP-Code</span>
                                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                                  Gültig noch {totp.remainingSeconds}s
                                </span>
                              </div>
                              <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                                <span className="text-base font-mono font-semibold tracking-widest tabular-nums text-blue-700 dark:text-blue-400">
                                  {totp.code.slice(0, 3)} {totp.code.slice(3)}
                                </span>
                                <button
                                  type="button"
                                  onClick={() => void copyValue('share-totp', totp.code)}
                                  className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                                  aria-label="TOTP-Code kopieren"
                                >
                                  {copiedField === 'share-totp' ? (
                                    <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                                  ) : (
                                    <Copy className="w-4 h-4" />
                                  )}
                                </button>
                              </div>
                            </div>
                          )}

                          {selectedEntry.url && (
                            <div className="space-y-1">
                              <span className="text-xs font-medium text-slate-500 dark:text-slate-400">URL</span>
                              <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                                {isSafeHttpUrl(selectedEntry.url) ? (
                                  <a
                                    href={selectedEntry.url}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-xs font-mono text-blue-700 dark:text-blue-400 hover:underline truncate inline-flex items-center gap-1"
                                  >
                                    <span className="truncate">{selectedEntry.url}</span>
                                    <ExternalLink className="w-3 h-3 shrink-0" />
                                  </a>
                                ) : (
                                  <span className="text-xs font-mono text-slate-700 dark:text-slate-300 truncate">
                                    {selectedEntry.url}
                                  </span>
                                )}
                                <button
                                  type="button"
                                  onClick={() => void copyValue('share-url', selectedEntry.url)}
                                  className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                                  aria-label="URL kopieren"
                                >
                                  {copiedField === 'share-url' ? (
                                    <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                                  ) : (
                                    <Copy className="w-4 h-4" />
                                  )}
                                </button>
                              </div>
                            </div>
                          )}

                          {/* Custom Fields */}
                          {selectedEntry.customFields.length > 0 && (
                            <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                              <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                                Zusätzliche Eigenschaften ({selectedEntry.customFields.length})
                              </div>
                              <div className="space-y-2">
                                {selectedEntry.customFields.map((cf) => {
                                  const isRevealed = !cf.protected || Boolean(revealedCustomKeys[cf.key]);
                                  return (
                                    <div
                                      key={cf.key}
                                      className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md"
                                    >
                                      <div className="min-w-0">
                                        <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                                          {cf.key}
                                        </div>
                                        <div className="text-xs font-mono text-slate-900 dark:text-slate-100 truncate">
                                          {isRevealed ? cf.value : '••••••••••••'}
                                        </div>
                                      </div>
                                      <div className="flex items-center gap-1 shrink-0">
                                        {cf.protected && (
                                          <button
                                            type="button"
                                            onClick={() =>
                                              setRevealedCustomKeys((prev) => ({
                                                ...prev,
                                                [cf.key]: !prev[cf.key],
                                              }))
                                            }
                                            className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                                          >
                                            {isRevealed ? (
                                              <EyeOff className="w-3.5 h-3.5" />
                                            ) : (
                                              <Eye className="w-3.5 h-3.5" />
                                            )}
                                          </button>
                                        )}
                                        <button
                                          type="button"
                                          onClick={() => void copyValue(`cf-${cf.key}`, cf.value)}
                                          className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                                        >
                                          {copiedField === `cf-${cf.key}` ? (
                                            <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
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

                          {/* SSH Key */}
                          {selectedEntry.sshKey && (
                            <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                                <Terminal className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                                <span>SSH-Schlüssel (KeeAgent)</span>
                              </div>
                              <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-1.5 text-xs">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-mono text-slate-800 dark:text-slate-200 truncate">
                                    {selectedEntry.sshKey.attachmentName}
                                  </span>
                                  {selectedEntry.sshKey.publicKey && (
                                    <button
                                      type="button"
                                      onClick={() => void copyValue('share-ssh-pub', selectedEntry.sshKey!.publicKey)}
                                      className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
                                    >
                                      {copiedField === 'share-ssh-pub' ? (
                                        <Check className="w-3 h-3 text-emerald-600" />
                                      ) : (
                                        <Copy className="w-3 h-3" />
                                      )}
                                      <span>Public Key kopieren</span>
                                    </button>
                                  )}
                                </div>
                                {selectedEntry.sshKey.fingerprint && (
                                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                                    {selectedEntry.sshKey.fingerprint}
                                  </div>
                                )}
                              </div>
                            </div>
                          )}

                          {/* Passkey */}
                          {selectedEntry.passkey && (
                            <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                                <Fingerprint className="w-3.5 h-3.5 text-indigo-700 dark:text-indigo-400" />
                                <span>Passkey (WebAuthn / FIDO2)</span>
                              </div>
                              <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-xs space-y-1">
                                <div className="font-mono text-slate-900 dark:text-slate-100">
                                  {selectedEntry.passkey.relyingParty} · {selectedEntry.passkey.username}
                                </div>
                                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                                  Credential-ID: {selectedEntry.passkey.credentialId}
                                </div>
                              </div>
                            </div>
                          )}

                          {/* Attachments */}
                          {visibleAttachments.length > 0 && (
                            <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                                <Paperclip className="w-3.5 h-3.5 text-slate-500" />
                                <span>Dateianhänge ({visibleAttachments.length})</span>
                              </div>
                              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
                                {visibleAttachments.map((att) => (
                                  <div
                                    key={att.name}
                                    className="px-3 py-2 bg-slate-50 dark:bg-slate-950 flex items-center justify-between gap-2 text-xs"
                                  >
                                    <div className="min-w-0">
                                      <div className="font-mono text-slate-900 dark:text-slate-100 truncate">
                                        {att.name}
                                      </div>
                                      <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                                        {formatBytes(att.sizeBytes)}
                                      </div>
                                    </div>
                                    <button
                                      type="button"
                                      onClick={() =>
                                        void handleDownloadSharedAttachment(
                                          selectedShare.id,
                                          selectedEntry.id,
                                          att.name
                                        )
                                      }
                                      className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 hover:bg-white dark:hover:bg-slate-900 rounded whitespace-nowrap shrink-0"
                                    >
                                      <Download className="w-3 h-3" />
                                      <span>Herunterladen</span>
                                    </button>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}

                          {/* Notes */}
                          {selectedEntry.notes && (
                            <div className="space-y-1 pt-2 border-t border-slate-200 dark:border-slate-800">
                              <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Notizen</span>
                              <pre className="p-3 text-xs font-sans whitespace-pre-wrap text-slate-800 dark:text-slate-200 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                                {selectedEntry.notes}
                              </pre>
                            </div>
                          )}
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          )}
        </>
      )}

      {/* OUTGOING SHARES */}
      {tab === 'outgoing' && (
        <div className="space-y-4">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-x-auto">
            {outgoing.length === 0 ? (
              <div className="p-12 text-center space-y-2">
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  Sie haben noch keine Einträge oder Ordner geteilt
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                  {canShare
                    ? 'Klicken Sie oben auf „Eintrag / Ordner teilen“ oder direkt im Tresor auf das Teilen-Symbol, um Einträge oder ganze Ordner nur-lesend für andere Benutzer oder Gruppen freizugeben.'
                    : 'Sobald ein Administrator Ihnen oder einer Ihrer Gruppen das Freigaberecht erteilt, können Sie hier eigene Einträge und Ordner teilen.'}
                </p>
              </div>
            ) : (
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-3 px-4">Typ</th>
                    <th className="py-3 px-4">Freigegebener Inhalt</th>
                    <th className="py-3 px-4">Empfänger</th>
                    <th className="py-3 px-4">Freigegebene Felder</th>
                    <th className="py-3 px-4">Hinweis</th>
                    <th className="py-3 px-4 text-right">Importe</th>
                    <th className="py-3 px-4 text-right">Erstellt am</th>
                    <th className="py-3 px-4 text-right">Aktionen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {outgoing.map((share) => (
                    <tr key={share.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors">
                      <td className="py-3 px-4 whitespace-nowrap text-slate-700 dark:text-slate-300">
                        <span className="inline-flex items-center gap-1.5">
                          {share.itemType === 'folder' ? (
                            <Folder className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400" />
                          ) : (
                            <KeyRound className="w-3.5 h-3.5 text-slate-500" />
                          )}
                          <span>{share.itemType === 'folder' ? 'Ordner' : 'Eintrag'}</span>
                        </span>
                      </td>
                      <td className="py-3 px-4 font-medium text-slate-900 dark:text-slate-100">
                        {share.sourceLabel}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap text-slate-700 dark:text-slate-300">
                        <span className="inline-flex items-center gap-1.5">
                          {share.targetType === 'group' ? (
                            <Users className="w-3.5 h-3.5 text-slate-500" />
                          ) : (
                            <User className="w-3.5 h-3.5 text-slate-500" />
                          )}
                          <span>
                            {share.targetType === 'group' ? `Gruppe: ${share.targetName}` : share.targetName}
                          </span>
                        </span>
                      </td>
                      <td className="py-3 px-4 text-slate-600 dark:text-slate-300 max-w-xs">
                        {formatSharedFieldsSummary(share.sharedFields)}
                      </td>
                      <td className="py-3 px-4 text-slate-500 dark:text-slate-400 max-w-[180px] truncate">
                        {share.note || '—'}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {share.totalImports}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatDateTime(share.createdAt)}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {vault && (
                            <button
                              type="button"
                              onClick={() => setEditingOutgoingShare(share)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded transition-colors"
                              title="Freigegebene Felder anpassen"
                            >
                              <SlidersHorizontal className="w-3 h-3" />
                              <span>Felder</span>
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => setRevokingShareTarget(share)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-red-700 dark:text-red-400 border border-red-200 dark:border-red-900 hover:bg-red-50 dark:hover:bg-red-950/40 rounded transition-colors"
                          >
                            <Trash2 className="w-3 h-3" />
                            <span>Widerrufen</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            Hinweis: Durch das Widerrufen verlieren Empfänger sofort den Zugriff auf die Freigabe im Webinterface.
            Bereits manuell in deren KDBX4-Dateien kopierte Einträge bleiben dort unabhängig bestehen.
          </p>
        </div>
      )}

      {(shareModalOpen || editingOutgoingShare) && vault && (
        <ShareItemModal
          vault={vault}
          editingShare={editingOutgoingShare}
          existingShares={outgoing}
          onClose={() => {
            setShareModalOpen(false);
            setEditingOutgoingShare(null);
          }}
          onShared={(summary) => {
            setShareModalOpen(false);
            setEditingOutgoingShare(null);
            setNotice({ text: summary });
            setTab('outgoing');
            void loadShares();
            onSharesChanged?.();
          }}
        />
      )}

      {revokingShareTarget && (
        <RevokeShareModal
          share={revokingShareTarget}
          onClose={() => setRevokingShareTarget(null)}
          onRevoked={handleShareRevoked}
        />
      )}
    </div>
  );
}
