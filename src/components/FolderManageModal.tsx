import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Folder, FolderPlus, Pencil, Trash2, X } from 'lucide-react';
import { api } from '../api';
import type { VaultFolder, VaultPayload } from '../types';
import { getFolderSubtreeIds } from '../utils/folders';

export interface FolderManageModalProps {
  mode: 'create' | 'edit' | 'delete';
  folder: VaultFolder | null;
  initialParentFolderId?: string | null;
  allFolders: VaultFolder[];
  folderShareCount: number;
  onClose: () => void;
  onCreated: (vault: VaultPayload, folderId: string, folderPath: string) => void;
  onUpdated: (
    vault: VaultPayload,
    folderId: string,
    folderPath: string,
    updatedShareCount: number,
    moved: boolean,
    renamed: boolean
  ) => void;
  onDeleted: (
    vault: VaultPayload,
    deletedFolderId: string,
    movedToFolderId: string | undefined,
    movedEntriesCount: number,
    removedShareCount: number
  ) => void;
}

export function FolderManageModal({
  mode,
  folder,
  initialParentFolderId = null,
  allFolders,
  folderShareCount,
  onClose,
  onCreated,
  onUpdated,
  onDeleted,
}: FolderManageModalProps) {
  const rootFolder = useMemo(() => allFolders.find((f) => f.isRoot) || null, [allFolders]);

  // IDs that cannot be selected as parent or move target (the folder itself + all its descendants)
  const forbiddenIds = useMemo(() => {
    if (!folder) return new Set<string>();
    return getFolderSubtreeIds(allFolders, folder.id);
  }, [allFolders, folder]);

  // Candidate parent folders for 'create' and 'edit' (excludes virtual root & forbidden subtree)
  const parentCandidates = useMemo(
    () => allFolders.filter((f) => !f.isRoot && !forbiddenIds.has(f.id)),
    [allFolders, forbiddenIds]
  );

  // Candidate move targets for 'delete' (includes Allgemein/root, excludes folder & all its descendants)
  const deleteMoveTargets = useMemo(
    () => allFolders.filter((f) => !forbiddenIds.has(f.id)),
    [allFolders, forbiddenIds]
  );

  const defaultMoveTargetId = useMemo(() => {
    const root = deleteMoveTargets.find((f) => f.isRoot);
    return root?.id || deleteMoveTargets[0]?.id || '';
  }, [deleteMoveTargets]);

  const initialParentValue = useMemo(() => {
    if (mode === 'create') {
      if (!initialParentFolderId) return '';
      const found = allFolders.find((f) => f.id === initialParentFolderId && !f.isRoot);
      return found ? found.id : '';
    }
    if (mode === 'edit' && folder) {
      if (!folder.parentId || folder.parentId === rootFolder?.id) return '';
      return folder.parentId;
    }
    return '';
  }, [mode, folder, initialParentFolderId, allFolders, rootFolder?.id]);

  const affectedEntryCount = folder ? folder.totalEntryCount : 0;

  const [name, setName] = useState(mode === 'create' ? '' : folder?.name || '');
  const [parentFolderId, setParentFolderId] = useState<string>(initialParentValue);
  const [deleteStrategy, setDeleteStrategy] = useState<'move' | 'purge'>(
    affectedEntryCount > 0 && deleteMoveTargets.length > 0 ? 'move' : 'purge'
  );
  const [targetFolderId, setTargetFolderId] = useState(defaultMoveTargetId);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setName(mode === 'create' ? '' : folder?.name || '');
    setParentFolderId(initialParentValue);
    setDeleteStrategy(affectedEntryCount > 0 && deleteMoveTargets.length > 0 ? 'move' : 'purge');
    setTargetFolderId(defaultMoveTargetId);
    setError(null);
  }, [mode, folder, initialParentValue, affectedEntryCount, deleteMoveTargets.length, defaultMoveTargetId]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !submitting) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose, submitting]);

  const previewPath = useMemo(() => {
    const trimmed = name.trim() || 'Neuer Ordner';
    if (!parentFolderId) return trimmed;
    const parent = allFolders.find((f) => f.id === parentFolderId);
    return parent ? `${parent.path} / ${trimmed}` : trimmed;
  }, [name, parentFolderId, allFolders]);

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setError('Bitte geben Sie einen Ordnernamen ein.');
      return;
    }
    if (trimmed.length > 64) {
      setError('Der Ordnername darf maximal 64 Zeichen lang sein.');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const res = await api.createFolder(trimmed, parentFolderId || null);
      const created = res.vault.folders.find((f) => f.id === res.folderId);
      onCreated(res.vault, res.folderId, created?.path || trimmed);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ordner konnte nicht angelegt werden');
    } finally {
      setSubmitting(false);
    }
  };

  const handleEditSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!folder) return;
    const trimmed = name.trim();
    if (!trimmed) {
      setError('Bitte geben Sie einen Ordnernamen ein.');
      return;
    }
    if (trimmed.length > 64) {
      setError('Der Ordnername darf maximal 64 Zeichen lang sein.');
      return;
    }

    const renamed = trimmed !== folder.name;
    const moved = parentFolderId !== initialParentValue;
    if (!renamed && !moved) {
      onClose();
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const res = await api.updateFolder(folder.id, trimmed, parentFolderId || null);
      const updated = res.vault.folders.find((f) => f.id === res.folderId);
      onUpdated(res.vault, res.folderId, updated?.path || trimmed, res.updatedShareCount, moved, renamed);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ordner konnte nicht aktualisiert werden');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteConfirm = async () => {
    if (!folder) return;
    const moveTarget =
      affectedEntryCount > 0 && deleteStrategy === 'move' && targetFolderId ? targetFolderId : undefined;
    setSubmitting(true);
    setError(null);
    try {
      const res = await api.deleteFolder(folder.id, moveTarget);
      onDeleted(res.vault, folder.id, moveTarget, res.movedEntriesCount, res.removedShareCount);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ordner konnte nicht gelöscht werden');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4"
      onClick={() => {
        if (!submitting) onClose();
      }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="folder-manage-modal-title"
    >
      <div
        className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-start justify-between gap-4">
          <div className="min-w-0 space-y-0.5">
            <h2
              id="folder-manage-modal-title"
              className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2"
            >
              {mode === 'create' ? (
                <FolderPlus className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
              ) : mode === 'edit' ? (
                <Pencil className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
              ) : (
                <Trash2 className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
              )}
              <span>
                {mode === 'create'
                  ? parentFolderId
                    ? 'Neuen Unterordner anlegen'
                    : 'Neuen Ordner anlegen'
                  : mode === 'edit'
                    ? 'Ordner bearbeiten'
                    : 'Ordner löschen'}
              </span>
            </h2>
            {mode === 'create' ? (
              <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
                Pfad: <span className="font-mono">{previewPath}</span>
              </p>
            ) : (
              folder && (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  <span>{folder.path}</span>
                  <span aria-hidden="true"> · </span>
                  <span className="font-mono tabular-nums">
                    {affectedEntryCount} {affectedEntryCount === 1 ? 'Eintrag' : 'Einträge'}
                  </span>
                  {folder.childFolderCount > 0 && (
                    <>
                      <span aria-hidden="true"> · </span>
                      <span className="font-mono tabular-nums">
                        {folder.childFolderCount} {folder.childFolderCount === 1 ? 'Unterordner' : 'Unterordner'}
                      </span>
                    </>
                  )}
                  {folderShareCount > 0 && (
                    <>
                      <span aria-hidden="true"> · </span>
                      <span>
                        {folderShareCount} aktive {folderShareCount === 1 ? 'Freigabe' : 'Freigaben'}
                      </span>
                    </>
                  )}
                </p>
              )
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            className="p-1.5 min-w-[36px] min-h-[36px] inline-flex items-center justify-center text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white rounded-md transition-colors disabled:opacity-50"
            aria-label="Schließen"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        {mode === 'create' || mode === 'edit' ? (
          <form onSubmit={mode === 'create' ? handleCreateSubmit : handleEditSubmit} className="p-5 space-y-4">
            {error && (
              <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                {error}
              </div>
            )}

            <div className="space-y-1.5">
              <label
                htmlFor="folder-name-input"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                {mode === 'create' ? 'Ordnername' : 'Neuer Ordnername'}
              </label>
              <input
                id="folder-name-input"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                maxLength={64}
                autoFocus
                disabled={submitting}
                placeholder="z. B. Infrastruktur oder Produktion"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
              />
              <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span>Wird als echte KDBX4-Gruppe gespeichert (KeePassXC-kompatibel).</span>
                <span className="font-mono tabular-nums">{name.trim().length}/64</span>
              </div>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="folder-parent-select"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Übergeordneter Ordner
              </label>
              <select
                id="folder-parent-select"
                value={parentFolderId}
                onChange={(e) => setParentFolderId(e.target.value)}
                disabled={submitting}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
              >
                <option value="">Oberste Ebene (kein übergeordneter Ordner)</option>
                {parentCandidates.map((candidate) => (
                  <option key={candidate.id} value={candidate.id}>
                    {candidate.path}
                  </option>
                ))}
              </select>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                Zielpfad: <span className="font-mono text-slate-700 dark:text-slate-300">{previewPath}</span>
              </p>
            </div>

            {mode === 'edit' && folderShareCount > 0 && (
              <p className="text-xs text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 rounded-md p-3">
                Der neue Ordnerpfad wird automatisch auch in {folderShareCount} bestehenden{' '}
                {folderShareCount === 1 ? 'Freigabe' : 'Freigaben'} aktualisiert.
              </p>
            )}

            <div className="pt-2 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={onClose}
                disabled={submitting}
                className="px-4 py-2 min-h-[44px] sm:min-h-0 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                disabled={submitting || !name.trim()}
                className="px-4 py-2 min-h-[44px] sm:min-h-0 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
              >
                {submitting
                  ? mode === 'create'
                    ? 'Lege an…'
                    : 'Speichere…'
                  : mode === 'create'
                    ? 'Ordner anlegen'
                    : 'Speichern'}
              </button>
            </div>
          </form>
        ) : (
          folder && (
            <div className="p-5 space-y-4">
              {error && (
                <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                  {error}
                </div>
              )}

              <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                Möchten Sie den Ordner{' '}
                <strong className="font-semibold text-slate-900 dark:text-white">„{folder.path}“</strong>
                {folder.childFolderCount > 0 ? ' samt enthaltenen Unterordnern' : ''} aus Ihrer KDBX4-Datenbank
                entfernen?
              </p>

              {affectedEntryCount > 0 ? (
                <div className="space-y-2.5">
                  {deleteMoveTargets.length > 0 && (
                    <label
                      className={`block p-3 rounded-md border cursor-pointer transition-colors ${
                        deleteStrategy === 'move'
                          ? 'border-blue-600 bg-blue-50/60 dark:bg-blue-950/30 dark:border-blue-500'
                          : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <div className="flex items-start gap-2.5">
                        <input
                          type="radio"
                          name="folder-delete-strategy"
                          checked={deleteStrategy === 'move'}
                          onChange={() => setDeleteStrategy('move')}
                          className="mt-0.5 accent-blue-700"
                        />
                        <div className="flex-1 min-w-0 space-y-2">
                          <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                            {affectedEntryCount === 1
                              ? 'Eintrag behalten und verschieben (empfohlen)'
                              : `Alle ${affectedEntryCount} Einträge behalten und verschieben (empfohlen)`}
                          </div>
                          {deleteStrategy === 'move' && (
                            <div className="flex items-center gap-2">
                              <Folder className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                              <select
                                value={targetFolderId}
                                onChange={(e) => setTargetFolderId(e.target.value)}
                                aria-label="Zielordner für Einträge"
                                className="flex-1 min-w-0 px-2.5 py-1.5 text-xs bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                              >
                                {deleteMoveTargets.map((f) => (
                                  <option key={f.id} value={f.id}>
                                    {f.path} ({f.totalEntryCount})
                                  </option>
                                ))}
                              </select>
                            </div>
                          )}
                        </div>
                      </div>
                    </label>
                  )}

                  <label
                    className={`block p-3 rounded-md border cursor-pointer transition-colors ${
                      deleteStrategy === 'purge'
                        ? 'border-red-600 bg-red-50/60 dark:bg-red-950/30 dark:border-red-500'
                        : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-start gap-2.5">
                      <input
                        type="radio"
                        name="folder-delete-strategy"
                        checked={deleteStrategy === 'purge'}
                        onChange={() => setDeleteStrategy('purge')}
                        className="mt-0.5 accent-red-600"
                      />
                      <div className="space-y-0.5">
                        <div className="text-xs font-medium text-red-700 dark:text-red-300">
                          Ordner zusammen mit{' '}
                          {affectedEntryCount === 1
                            ? 'dem enthaltenen Eintrag'
                            : `allen ${affectedEntryCount} Einträgen`}{' '}
                          löschen
                        </div>
                        <p className="text-[11px] text-slate-600 dark:text-slate-400">
                          Ordner, Unterordner und Einträge werden in den KDBX4-Papierkorb verschoben und können dort
                          wiederhergestellt oder endgültig gelöscht werden.
                        </p>
                      </div>
                    </div>
                  </label>
                </div>
              ) : (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Dieser Ordner enthält keine Einträge und wird in den KDBX4-Papierkorb verschoben.
                </p>
              )}

              {folderShareCount > 0 && (
                <div className="p-3 text-xs text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 rounded-md flex items-start gap-2.5">
                  <AlertTriangle className="w-4 h-4 text-amber-700 dark:text-amber-400 shrink-0 mt-0.5" />
                  <span>
                    {folderShareCount === 1
                      ? '1 aktive Ordner-Freigabe wird beim Löschen ebenfalls entfernt.'
                      : `${folderShareCount} aktive Ordner-Freigaben werden beim Löschen ebenfalls entfernt.`}{' '}
                    Falls Empfänger die Daten bereits importiert haben, sollten betroffene Passwörter geändert werden.
                  </span>
                </div>
              )}

              <div className="pt-2 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={onClose}
                  disabled={submitting}
                  className="px-4 py-2 min-h-[44px] sm:min-h-0 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
                >
                  Abbrechen
                </button>
                <button
                  type="button"
                  onClick={() => void handleDeleteConfirm()}
                  disabled={submitting}
                  className="px-4 py-2 min-h-[44px] sm:min-h-0 text-xs font-medium text-white bg-red-600 hover:bg-red-700 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
                >
                  {submitting
                    ? 'Lösche…'
                    : affectedEntryCount > 0 && deleteStrategy === 'move'
                      ? 'Verschieben & löschen'
                      : 'Ordner löschen'}
                </button>
              </div>
            </div>
          )
        )}
      </div>
    </div>
  );
}
