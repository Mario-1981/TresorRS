import React, { useEffect, useMemo, useState } from 'react';
import { Folder, KeyRound, Lock, Share2, SlidersHorizontal, User, Users, X } from 'lucide-react';
import { api } from '../api';
import {
  DEFAULT_SHARE_FIELDS,
  type OutgoingShare,
  type ShareDirectory,
  type ShareFieldOptions,
  type ShareItemType,
  type ShareTargetType,
  type VaultPayload,
} from '../types';
import { getFolderAncestorIds, getFolderSubtreeIds } from '../utils/folders';

interface ShareItemModalProps {
  vault: VaultPayload;
  initialItemType?: ShareItemType;
  initialSourceItemId?: string;
  editingShare?: OutgoingShare | null;
  existingShares?: OutgoingShare[];
  onClose: () => void;
  onShared: (summary: string) => void;
}

export function ShareItemModal({
  vault,
  initialItemType = 'entry',
  initialSourceItemId,
  editingShare = null,
  existingShares = [],
  onClose,
  onShared,
}: ShareItemModalProps) {
  const isEditing = Boolean(editingShare);

  const [itemType, setItemType] = useState<ShareItemType>(editingShare?.itemType ?? initialItemType);
  const [sourceItemId, setSourceItemId] = useState<string>(() => {
    if (editingShare) return editingShare.sourceItemId;
    if (initialSourceItemId) return initialSourceItemId;
    if (initialItemType === 'folder') return vault.folders[0]?.id || '';
    return vault.entries[0]?.id || '';
  });

  const [targetType, setTargetType] = useState<ShareTargetType>(editingShare?.targetType ?? 'user');
  const [targetId, setTargetId] = useState<string>(editingShare?.targetId ?? '');
  const [note, setNote] = useState(editingShare?.note ?? '');

  // Granular field selection — strictly default OFF (only Username, Password, URL)
  const [fields, setFields] = useState<ShareFieldOptions>(() =>
    editingShare ? { ...DEFAULT_SHARE_FIELDS, ...editingShare.sharedFields } : { ...DEFAULT_SHARE_FIELDS }
  );

  const [directory, setDirectory] = useState<ShareDirectory | null>(null);
  const [loadingDir, setLoadingDir] = useState(!isEditing);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (isEditing) return;
    let active = true;
    setLoadingDir(true);
    setError(null);
    api
      .getShareDirectory()
      .then((dir) => {
        if (!active) return;
        setDirectory(dir);
        if (dir.users.length > 0) {
          setTargetType('user');
          setTargetId(dir.users[0].id);
        } else if (dir.groups.length > 0) {
          setTargetType('group');
          setTargetId(dir.groups[0].id);
        }
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Empfängerliste konnte nicht geladen werden');
      })
      .finally(() => {
        if (active) setLoadingDir(false);
      });
    return () => {
      active = false;
    };
  }, [isEditing]);

  // Compute preview stats for the selected entry or folder so the user sees what optional data exists
  const sourceEntries = useMemo(() => {
    if (itemType === 'entry') {
      const found = vault.entries.find((e) => e.id === sourceItemId);
      return found ? [found] : [];
    }
    const subtreeIds = getFolderSubtreeIds(vault.folders, sourceItemId);
    return vault.entries.filter((e) => subtreeIds.has(e.folderId));
  }, [vault.entries, vault.folders, itemType, sourceItemId]);

  const singleEntry = itemType === 'entry' ? sourceEntries[0] || null : null;

  // Detect if the exact (itemType, sourceItemId, targetType, targetId) is already shared
  const matchingExistingShare = useMemo(() => {
    if (isEditing || !sourceItemId || !targetId || existingShares.length === 0) return null;
    return (
      existingShares.find(
        (s) =>
          s.itemType === itemType &&
          s.sourceItemId === sourceItemId &&
          s.targetType === targetType &&
          s.targetId === targetId
      ) || null
    );
  }, [isEditing, existingShares, itemType, sourceItemId, targetType, targetId]);

  // Recipients already shared for the currently chosen source item (to mark in dropdown)
  const alreadySharedTargetIds = useMemo(() => {
    const userIds = new Set<string>();
    const groupIds = new Set<string>();
    if (!sourceItemId) return { userIds, groupIds };
    for (const s of existingShares) {
      if (s.itemType === itemType && s.sourceItemId === sourceItemId) {
        if (s.targetType === 'user') userIds.add(s.targetId);
        else groupIds.add(s.targetId);
      }
    }
    return { userIds, groupIds };
  }, [existingShares, itemType, sourceItemId]);

  // Also detect if an entry's parent or ancestor folder is already shared with the chosen recipient
  const inheritedFolderShareForRecipient = useMemo(() => {
    if (isEditing || matchingExistingShare || itemType !== 'entry' || !singleEntry || !targetId) {
      return null;
    }
    const folderChain = [singleEntry.folderId, ...getFolderAncestorIds(vault.folders, singleEntry.folderId)];
    return (
      existingShares.find(
        (s) =>
          s.itemType === 'folder' &&
          folderChain.includes(s.sourceItemId) &&
          s.targetType === targetType &&
          s.targetId === targetId
      ) || null
    );
  }, [isEditing, matchingExistingShare, itemType, singleEntry, targetType, targetId, existingShares, vault.folders]);

  // Whenever source/recipient changes in create mode, load existing share settings or reset to defaults
  useEffect(() => {
    if (isEditing) return;
    if (matchingExistingShare) {
      setFields({ ...DEFAULT_SHARE_FIELDS, ...matchingExistingShare.sharedFields });
      setNote(matchingExistingShare.note || '');
    } else {
      setFields({ ...DEFAULT_SHARE_FIELDS });
      setNote('');
    }
  }, [isEditing, matchingExistingShare, itemType, sourceItemId, targetType, targetId]);

  const singleEntryCustomKeys = useMemo(
    () => (singleEntry ? singleEntry.customFields.map((cf) => cf.key) : []),
    [singleEntry]
  );
  const singleEntryRegularAttachments = useMemo(
    () =>
      singleEntry
        ? singleEntry.attachments
            .filter((a) => !a.isKeeAgentSettings && !a.isSshPrivateKey && !a.isSshPublicKey)
            .map((a) => a.name)
        : [],
    [singleEntry]
  );

  const stats = useMemo(() => {
    let notesCount = 0;
    let totpCount = 0;
    let customFieldEntries = 0;
    let customFieldTotal = 0;
    let attachmentEntries = 0;
    let attachmentTotal = 0;
    let sshCount = 0;
    let passkeyCount = 0;
    let metaCount = 0;

    for (const e of sourceEntries) {
      if (e.notes.trim()) notesCount++;
      if (e.totpSecret.trim()) totpCount++;
      if (e.customFields.length > 0) {
        customFieldEntries++;
        customFieldTotal += e.customFields.length;
      }
      const regAtts = e.attachments.filter(
        (a) => !a.isKeeAgentSettings && !a.isSshPrivateKey && !a.isSshPublicKey
      );
      if (regAtts.length > 0) {
        attachmentEntries++;
        attachmentTotal += regAtts.length;
      }
      if (e.sshKey) sshCount++;
      if (e.passkey) passkeyCount++;
      if (e.tags.length > 0 || e.expires || e.overrideUrl || e.autoType.items.length > 0) {
        metaCount++;
      }
    }

    return {
      totalEntries: sourceEntries.length,
      notesCount,
      totpCount,
      customFieldEntries,
      customFieldTotal,
      attachmentEntries,
      attachmentTotal,
      sshCount,
      passkeyCount,
      metaCount,
    };
  }, [sourceEntries]);

  const handleItemTypeSwitch = (nextType: ShareItemType) => {
    setItemType(nextType);
    if (nextType === 'entry') {
      setSourceItemId(vault.entries[0]?.id || '');
    } else {
      setSourceItemId(vault.folders[0]?.id || '');
    }
  };

  const handleSourceItemChange = (nextId: string) => {
    setSourceItemId(nextId);
  };

  const handleTargetTypeSwitch = (nextType: ShareTargetType) => {
    setTargetType(nextType);
    if (!directory) return;
    if (nextType === 'user') {
      setTargetId(directory.users[0]?.id || '');
    } else {
      setTargetId(directory.groups[0]?.id || '');
    }
  };

  const toggleIncludeCustomFields = (checked: boolean) => {
    setFields((prev) => ({
      ...prev,
      includeCustomFields: checked,
      selectedCustomFieldKeys:
        checked && singleEntry && singleEntryCustomKeys.length > 0 ? [...singleEntryCustomKeys] : undefined,
    }));
  };

  const toggleSingleCustomKey = (key: string) => {
    setFields((prev) => {
      const current = prev.selectedCustomFieldKeys ?? [...singleEntryCustomKeys];
      const next = current.includes(key) ? current.filter((k) => k !== key) : [...current, key];
      return {
        ...prev,
        includeCustomFields: next.length > 0,
        selectedCustomFieldKeys: next.length > 0 ? next : undefined,
      };
    });
  };

  const toggleIncludeAttachments = (checked: boolean) => {
    setFields((prev) => ({
      ...prev,
      includeAttachments: checked,
      selectedAttachmentNames:
        checked && singleEntry && singleEntryRegularAttachments.length > 0
          ? [...singleEntryRegularAttachments]
          : undefined,
    }));
  };

  const toggleSingleAttachment = (name: string) => {
    setFields((prev) => {
      const current = prev.selectedAttachmentNames ?? [...singleEntryRegularAttachments];
      const next = current.includes(name) ? current.filter((n) => n !== name) : [...current, name];
      return {
        ...prev,
        includeAttachments: next.length > 0,
        selectedAttachmentNames: next.length > 0 ? next : undefined,
      };
    });
  };

  const handleSelectStandardOnly = () => {
    setFields({ ...DEFAULT_SHARE_FIELDS });
  };

  const handleSelectAllOptional = () => {
    setFields({
      includeNotes: true,
      includeTotp: true,
      includeCustomFields: true,
      selectedCustomFieldKeys:
        singleEntry && singleEntryCustomKeys.length > 0 ? [...singleEntryCustomKeys] : undefined,
      includeAttachments: true,
      selectedAttachmentNames:
        singleEntry && singleEntryRegularAttachments.length > 0
          ? [...singleEntryRegularAttachments]
          : undefined,
      includeSshKey: true,
      includePasskey: true,
      includeMeta: true,
    });
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);

    const payloadFields: ShareFieldOptions = {
      includeNotes: fields.includeNotes,
      includeTotp: fields.includeTotp,
      includeCustomFields: fields.includeCustomFields,
      ...(fields.includeCustomFields && itemType === 'entry' && fields.selectedCustomFieldKeys
        ? { selectedCustomFieldKeys: fields.selectedCustomFieldKeys }
        : {}),
      includeAttachments: fields.includeAttachments,
      ...(fields.includeAttachments && itemType === 'entry' && fields.selectedAttachmentNames
        ? { selectedAttachmentNames: fields.selectedAttachmentNames }
        : {}),
      includeSshKey: fields.includeSshKey,
      includePasskey: fields.includePasskey,
      includeMeta: fields.includeMeta,
    };

    try {
      if (editingShare) {
        await api.updateShare(editingShare.id, {
          note: note.trim(),
          sharedFields: payloadFields,
        });
        onShared(`Freigabe-Umfang für „${editingShare.sourceLabel}“ wurde aktualisiert.`);
        return;
      }

      if (!sourceItemId || !targetId) {
        setError('Bitte wählen Sie einen Eintrag oder Ordner sowie einen Empfänger aus.');
        setSubmitting(false);
        return;
      }

      const sourceName =
        itemType === 'entry'
          ? vault.entries.find((en) => en.id === sourceItemId)?.title || 'Eintrag'
          : vault.folders.find((f) => f.id === sourceItemId)?.path || 'Ordner';
      const recipientName =
        targetType === 'user'
          ? directory?.users.find((u) => u.id === targetId)?.displayName || 'Benutzer'
          : `Gruppe „${directory?.groups.find((g) => g.id === targetId)?.name || 'Gruppe'}“`;

      if (matchingExistingShare) {
        await api.updateShare(matchingExistingShare.id, {
          note: note.trim(),
          sharedFields: payloadFields,
        });
        onShared(`Bestehende Freigabe für „${sourceName}“ (${recipientName}) wurde aktualisiert.`);
        return;
      }

      const result = await api.createShare({
        itemType,
        sourceItemId,
        targetType,
        targetId,
        note: note.trim(),
        sharedFields: payloadFields,
      });

      if (result.updated) {
        onShared(`Bestehende Freigabe für „${sourceName}“ (${recipientName}) wurde aktualisiert.`);
      } else {
        onShared(
          `${itemType === 'folder' ? 'Ordner' : 'Eintrag'} „${sourceName}“ wurde nur-lesend für ${recipientName} freigegeben.`
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Freigabe konnte nicht gespeichert werden');
    } finally {
      setSubmitting(false);
    }
  };

  const hasRecipients =
    isEditing ||
    Boolean(directory && (targetType === 'user' ? directory.users.length > 0 : directory.groups.length > 0));
  const hasSources = isEditing || (itemType === 'entry' ? vault.entries.length > 0 : vault.folders.length > 0);

  const describePresence = (count: number, noun?: string) => {
    if (stats.totalEntries === 0) return null;
    if (itemType === 'entry') {
      if (count === 0) return 'nicht hinterlegt';
      return noun ? `${count} ${noun}` : 'vorhanden';
    }
    if (count === 0) return 'in keinem Eintrag vorhanden';
    return noun ? `${count} ${noun}` : `in ${count} von ${stats.totalEntries} Einträgen`;
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="share-modal-title"
    >
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg max-w-xl w-full max-h-[90vh] flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            {isEditing ? (
              <SlidersHorizontal className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
            ) : (
              <Share2 className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
            )}
            <h3
              id="share-modal-title"
              className="font-display text-base font-semibold text-slate-900 dark:text-white truncate"
            >
              {isEditing ? `Freigabefelder anpassen: ${editingShare?.sourceLabel}` : 'Eintrag oder Ordner teilen'}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white rounded"
            aria-label="Dialog schließen"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Scrollable Form */}
        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col flex-1 min-h-0">
          <div className="p-6 space-y-5 overflow-y-auto flex-1">
            {!isEditing && (
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Nur-Lese-Freigabe im Webinterface — wird{' '}
                <span className="font-medium text-slate-800 dark:text-slate-200">
                  nicht automatisch in die KDBX4-Datei
                </span>{' '}
                der Empfänger geschrieben. Standardmäßig werden ausschließlich{' '}
                <span className="font-medium text-slate-800 dark:text-slate-200">Benutzername, Passwort und URL</span>{' '}
                freigegeben.
              </p>
            )}

            {isEditing && editingShare && (
              <div className="text-xs text-slate-600 dark:text-slate-400">
                Empfänger:{' '}
                <span className="font-medium text-slate-900 dark:text-slate-100">
                  {editingShare.targetType === 'group' ? `Gruppe „${editingShare.targetName}“` : editingShare.targetName}
                </span>{' '}
                · Typ: {editingShare.itemType === 'folder' ? 'Ordner' : 'Einzelner Eintrag'}
              </div>
            )}

            {error && (
              <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                {error}
              </div>
            )}

            {/* Source Selection (Create mode only) */}
            {!isEditing && (
              <div className="space-y-3">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Was möchten Sie teilen?
                </span>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => handleItemTypeSwitch('entry')}
                    className={`flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium rounded-md border transition-colors ${
                      itemType === 'entry'
                        ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/30 text-blue-800 dark:text-blue-300'
                        : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                    }`}
                  >
                    <KeyRound className="w-3.5 h-3.5 shrink-0" />
                    <span>Einzelner Eintrag</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleItemTypeSwitch('folder')}
                    className={`flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium rounded-md border transition-colors ${
                      itemType === 'folder'
                        ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/30 text-blue-800 dark:text-blue-300'
                        : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Folder className="w-3.5 h-3.5 shrink-0" />
                    <span>Ganzer Ordner</span>
                  </button>
                </div>

                {itemType === 'entry' ? (
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Tresoreintrag</span>
                    <select
                      value={sourceItemId}
                      onChange={(e) => handleSourceItemChange(e.target.value)}
                      disabled={vault.entries.length === 0}
                      className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    >
                      {vault.entries.length === 0 ? (
                        <option value="">Keine Einträge im Tresor vorhanden</option>
                      ) : (
                        vault.entries.map((entry) => (
                          <option key={entry.id} value={entry.id}>
                            {entry.title} ({entry.folderName})
                          </option>
                        ))
                      )}
                    </select>
                  </label>
                ) : (
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">KDBX4-Ordner</span>
                    <select
                      value={sourceItemId}
                      onChange={(e) => handleSourceItemChange(e.target.value)}
                      disabled={vault.folders.length === 0}
                      className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    >
                      {vault.folders.length === 0 ? (
                        <option value="">Keine Ordner vorhanden</option>
                      ) : (
                        vault.folders.map((folder) => (
                          <option key={folder.id} value={folder.id}>
                            {folder.path} ({folder.totalEntryCount}{' '}
                            {folder.totalEntryCount === 1 ? 'Eintrag' : 'Einträge'})
                          </option>
                        ))
                      )}
                    </select>
                  </label>
                )}
              </div>
            )}

            {/* Recipient Selection (Create mode only) */}
            {!isEditing && (
              <div className="space-y-3">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">Freigeben für</span>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => handleTargetTypeSwitch('user')}
                    className={`flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium rounded-md border transition-colors ${
                      targetType === 'user'
                        ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/30 text-blue-800 dark:text-blue-300'
                        : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                    }`}
                  >
                    <User className="w-3.5 h-3.5 shrink-0" />
                    <span>Benutzer ({directory?.users.length ?? 0})</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleTargetTypeSwitch('group')}
                    className={`flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium rounded-md border transition-colors ${
                      targetType === 'group'
                        ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/30 text-blue-800 dark:text-blue-300'
                        : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Users className="w-3.5 h-3.5 shrink-0" />
                    <span>Gruppe ({directory?.groups.length ?? 0})</span>
                  </button>
                </div>

                {loadingDir ? (
                  <div className="h-9 bg-slate-100 dark:bg-slate-800 rounded-md animate-pulse" />
                ) : targetType === 'user' ? (
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Ziel-Benutzer</span>
                    <select
                      value={targetId}
                      onChange={(e) => setTargetId(e.target.value)}
                      disabled={!directory || directory.users.length === 0}
                      className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    >
                      {!directory || directory.users.length === 0 ? (
                        <option value="">Keine anderen aktiven Benutzer vorhanden</option>
                      ) : (
                        directory.users.map((u) => (
                          <option key={u.id} value={u.id}>
                            {u.displayName} ({u.username})
                            {alreadySharedTargetIds.userIds.has(u.id) ? ' — bereits geteilt' : ''}
                          </option>
                        ))
                      )}
                    </select>
                  </label>
                ) : (
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Ziel-Gruppe</span>
                    <select
                      value={targetId}
                      onChange={(e) => setTargetId(e.target.value)}
                      disabled={!directory || directory.groups.length === 0}
                      className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    >
                      {!directory || directory.groups.length === 0 ? (
                        <option value="">Keine Gruppen vorhanden</option>
                      ) : (
                        directory.groups.map((g) => (
                          <option key={g.id} value={g.id}>
                            {g.name} ({g.memberCount} {g.memberCount === 1 ? 'Mitglied' : 'Mitglieder'})
                            {alreadySharedTargetIds.groupIds.has(g.id) ? ' — bereits geteilt' : ''}
                          </option>
                        ))
                      )}
                    </select>
                  </label>
                )}

                {matchingExistingShare && (
                  <div className="p-3 text-xs text-blue-900 dark:text-blue-200 bg-blue-50/70 dark:bg-blue-950/30 border border-blue-200 dark:border-blue-900 rounded-md leading-relaxed">
                    <span className="font-semibold">Bereits geteilt:</span>{' '}
                    {matchingExistingShare.targetType === 'group'
                      ? `Gruppe „${matchingExistingShare.targetName}“`
                      : matchingExistingShare.targetName}{' '}
                    hat bereits Zugriff auf diesen {itemType === 'folder' ? 'Ordner' : 'Eintrag'}. Ihre Änderungen{' '}
                    <span className="font-medium">aktualisieren die bestehende Freigabe</span>, statt ein Duplikat
                    anzulegen.
                  </div>
                )}

                {inheritedFolderShareForRecipient && (
                  <div className="p-3 text-xs text-amber-900 dark:text-amber-200 bg-amber-50/70 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 rounded-md leading-relaxed">
                    <span className="font-semibold">Hinweis zur Ordner-Freigabe:</span> Der übergeordnete Ordner „
                    {inheritedFolderShareForRecipient.sourceLabel}“ ist bereits für{' '}
                    {inheritedFolderShareForRecipient.targetType === 'group'
                      ? `Gruppe „${inheritedFolderShareForRecipient.targetName}“`
                      : inheritedFolderShareForRecipient.targetName}{' '}
                    freigegeben.
                  </div>
                )}
              </div>
            )}

            {/* Granular Field Scope Selector */}
            <div className="space-y-3 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Freizugebende Datenfelder
                </span>
                <div className="flex items-center gap-3 text-[11px]">
                  <button
                    type="button"
                    onClick={handleSelectStandardOnly}
                    className="text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white underline"
                  >
                    Nur Standard
                  </button>
                  <button
                    type="button"
                    onClick={handleSelectAllOptional}
                    className="text-blue-700 dark:text-blue-400 hover:underline"
                  >
                    Alle Zusatzfelder
                  </button>
                </div>
              </div>

              {/* Core Credentials (Always Included) */}
              <div className="px-3.5 py-2.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md flex items-center justify-between gap-3">
                <div className="flex items-center gap-2 min-w-0">
                  <Lock className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400 shrink-0" />
                  <span className="text-xs font-medium text-slate-900 dark:text-slate-100">
                    Titel, Benutzername, Passwort &amp; URL
                  </span>
                </div>
                <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
                  Standard (immer aktiv)
                </span>
              </div>

              {/* Granular Opt-In Checkboxes (All OFF by default) */}
              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
                {/* Notes */}
                <label className="px-3.5 py-2.5 flex items-center justify-between gap-3 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer">
                  <span className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={fields.includeNotes}
                      onChange={(e) => setFields((prev) => ({ ...prev, includeNotes: e.target.checked }))}
                      className="rounded border-slate-300 dark:border-slate-600 text-blue-700 focus:ring-blue-600"
                    />
                    <span className="text-xs font-medium text-slate-800 dark:text-slate-200">Notizen</span>
                  </span>
                  {describePresence(stats.notesCount) && (
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 shrink-0">
                      {describePresence(stats.notesCount)}
                    </span>
                  )}
                </label>

                {/* TOTP / 2FA */}
                <label className="px-3.5 py-2.5 flex items-center justify-between gap-3 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer">
                  <span className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={fields.includeTotp}
                      onChange={(e) => setFields((prev) => ({ ...prev, includeTotp: e.target.checked }))}
                      className="rounded border-slate-300 dark:border-slate-600 text-blue-700 focus:ring-blue-600"
                    />
                    <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      2FA / TOTP-Geheimnis
                    </span>
                  </span>
                  {describePresence(stats.totpCount) && (
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 shrink-0">
                      {describePresence(stats.totpCount)}
                    </span>
                  )}
                </label>

                {/* Custom Fields (+ per-key selection for single entry) */}
                <div className="bg-white dark:bg-slate-900">
                  <label className="px-3.5 py-2.5 flex items-center justify-between gap-3 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer">
                    <span className="flex items-center gap-2.5 min-w-0">
                      <input
                        type="checkbox"
                        checked={fields.includeCustomFields}
                        onChange={(e) => toggleIncludeCustomFields(e.target.checked)}
                        className="rounded border-slate-300 dark:border-slate-600 text-blue-700 focus:ring-blue-600"
                      />
                      <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                        Zusätzliche Eigenschaften (Attribute)
                      </span>
                    </span>
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 shrink-0">
                      {stats.customFieldTotal === 0
                        ? 'keine vorhanden'
                        : itemType === 'entry'
                          ? `${stats.customFieldTotal} ${stats.customFieldTotal === 1 ? 'Attribut' : 'Attribute'}`
                          : `${stats.customFieldTotal} in ${stats.customFieldEntries} Eintr.`}
                    </span>
                  </label>
                  {fields.includeCustomFields && singleEntry && singleEntryCustomKeys.length > 0 && (
                    <div className="px-9 pb-2.5 pt-0.5 space-y-1.5 bg-slate-50/70 dark:bg-slate-950/60 border-t border-slate-100 dark:border-slate-800/80">
                      {singleEntry.customFields.map((cf) => {
                        const checked =
                          fields.selectedCustomFieldKeys === undefined ||
                          fields.selectedCustomFieldKeys.includes(cf.key);
                        return (
                          <label
                            key={cf.key}
                            className="flex items-center justify-between gap-2 text-[11px] text-slate-700 dark:text-slate-300 cursor-pointer"
                          >
                            <span className="flex items-center gap-2 min-w-0">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleSingleCustomKey(cf.key)}
                                className="rounded border-slate-300 dark:border-slate-600 text-blue-700"
                              />
                              <span className="font-mono truncate">{cf.key}</span>
                            </span>
                            {cf.protected && (
                              <span className="text-[10px] text-slate-500 dark:text-slate-400 shrink-0">
                                geschützt
                              </span>
                            )}
                          </label>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Binary Attachments (+ per-file selection for single entry) */}
                <div className="bg-white dark:bg-slate-900">
                  <label className="px-3.5 py-2.5 flex items-center justify-between gap-3 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer">
                    <span className="flex items-center gap-2.5 min-w-0">
                      <input
                        type="checkbox"
                        checked={fields.includeAttachments}
                        onChange={(e) => toggleIncludeAttachments(e.target.checked)}
                        className="rounded border-slate-300 dark:border-slate-600 text-blue-700 focus:ring-blue-600"
                      />
                      <span className="text-xs font-medium text-slate-800 dark:text-slate-200">Dateianhänge</span>
                    </span>
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 shrink-0">
                      {stats.attachmentTotal === 0
                        ? 'keine vorhanden'
                        : itemType === 'entry'
                          ? `${stats.attachmentTotal} ${stats.attachmentTotal === 1 ? 'Datei' : 'Dateien'}`
                          : `${stats.attachmentTotal} in ${stats.attachmentEntries} Eintr.`}
                    </span>
                  </label>
                  {fields.includeAttachments && singleEntry && singleEntryRegularAttachments.length > 0 && (
                    <div className="px-9 pb-2.5 pt-0.5 space-y-1.5 bg-slate-50/70 dark:bg-slate-950/60 border-t border-slate-100 dark:border-slate-800/80">
                      {singleEntryRegularAttachments.map((attName) => {
                        const checked =
                          fields.selectedAttachmentNames === undefined ||
                          fields.selectedAttachmentNames.includes(attName);
                        return (
                          <label
                            key={attName}
                            className="flex items-center gap-2 text-[11px] text-slate-700 dark:text-slate-300 cursor-pointer"
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleSingleAttachment(attName)}
                              className="rounded border-slate-300 dark:border-slate-600 text-blue-700"
                            />
                            <span className="font-mono truncate">{attName}</span>
                          </label>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* SSH Key (KeeAgent) */}
                <label className="px-3.5 py-2.5 flex items-center justify-between gap-3 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer">
                  <span className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={fields.includeSshKey}
                      onChange={(e) => setFields((prev) => ({ ...prev, includeSshKey: e.target.checked }))}
                      className="rounded border-slate-300 dark:border-slate-600 text-blue-700 focus:ring-blue-600"
                    />
                    <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      SSH-Schlüssel (KeeAgent)
                    </span>
                  </span>
                  {describePresence(stats.sshCount) && (
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 shrink-0">
                      {describePresence(stats.sshCount)}
                    </span>
                  )}
                </label>

                {/* Passkey */}
                <label className="px-3.5 py-2.5 flex items-center justify-between gap-3 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer">
                  <span className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={fields.includePasskey}
                      onChange={(e) => setFields((prev) => ({ ...prev, includePasskey: e.target.checked }))}
                      className="rounded border-slate-300 dark:border-slate-600 text-blue-700 focus:ring-blue-600"
                    />
                    <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      Passkey (WebAuthn / FIDO2)
                    </span>
                  </span>
                  {describePresence(stats.passkeyCount) && (
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 shrink-0">
                      {describePresence(stats.passkeyCount)}
                    </span>
                  )}
                </label>

                {/* Tags, Expiry & Auto-Type */}
                <label className="px-3.5 py-2.5 flex items-center justify-between gap-3 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer">
                  <span className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={fields.includeMeta}
                      onChange={(e) => setFields((prev) => ({ ...prev, includeMeta: e.target.checked }))}
                      className="rounded border-slate-300 dark:border-slate-600 text-blue-700 focus:ring-blue-600"
                    />
                    <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      Tags, Ablaufdatum &amp; Auto-Type
                    </span>
                  </span>
                  {describePresence(stats.metaCount) && (
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 shrink-0">
                      {describePresence(stats.metaCount)}
                    </span>
                  )}
                </label>
              </div>
            </div>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Hinweis für Empfänger (optional)
              </span>
              <input
                type="text"
                maxLength={240}
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="z. B. Zugangsdaten für Staging-Deployment"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </label>
          </div>

          {/* Sticky Footer */}
          <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-2 shrink-0 bg-white dark:bg-slate-900">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
            >
              Abbrechen
            </button>
            <button
              type="submit"
              disabled={submitting || loadingDir || !hasRecipients || !hasSources}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md whitespace-nowrap"
            >
              {isEditing || matchingExistingShare ? (
                <SlidersHorizontal className="w-3.5 h-3.5" />
              ) : (
                <Share2 className="w-3.5 h-3.5" />
              )}
              <span>
                {submitting
                  ? 'Speichert…'
                  : isEditing
                    ? 'Freigabefelder speichern'
                    : matchingExistingShare
                      ? 'Bestehende Freigabe aktualisieren'
                      : 'Nur-lesend freigeben'}
              </span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
