import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Folder, Pencil, Trash2, X } from 'lucide-react';
import { api } from '../api';
import type { VaultFolder, VaultPayload } from '../types';

export interface FolderManageModalProps {
  mode: 'edit' | 'delete';
  folder: VaultFolder;
  allFolders: VaultFolder[];
  folderShareCount: number;
  onClose: () => void;
  onRenamed: (vault: VaultPayload, folderId: string, newName: string, updatedShareCount: number) => void;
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
  allFolders,
  folderShareCount,
  onClose,
  onRenamed,
  onDeleted,
}: FolderManageModalProps) {
  const otherFolders = useMemo(
    () => allFolders.filter((f) => f.id !== folder.id),
    [allFolders, folder.id]
  );

  const defaultMoveTargetId = useMemo(() => {
    const root = otherFolders.find((f) => f.isRoot);
    return root?.id || otherFolders[0]?.id || '';
  }, [otherFolders]);

  const [name, setName] = useState(folder.name);
  const [deleteStrategy, setDeleteStrategy] = useState<'move' | 'purge'>(
    folder.entryCount > 0 && otherFolders.length > 0 ? 'move' : 'purge'
  );
  const [targetFolderId, setTargetFolderId] = useState(defaultMoveTargetId);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setName(folder.name);
    setDeleteStrategy(folder.entryCount > 0 && otherFolders.length > 0 ? 'move' : 'purge');
    setTargetFolderId(defaultMoveTargetId);
    setError(null);
  }, [folder, otherFolders.length, defaultMoveTargetId]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !submitting) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose, submitting]);

  const handleRenameSubmit = async (e: React.FormEvent) => {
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
    if (trimmed === folder.name) {
      onClose();
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const res = await api.updateFolder(folder.id, trimmed);
      onRenamed(res.vault, res.folderId, trimmed, res.updatedShareCount);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ordner konnte nicht umbenannt werden');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteConfirm = async () => {
    const moveTarget =
      folder.entryCount > 0 && deleteStrategy === 'move' && targetFolderId ? targetFolderId : undefined;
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
              {mode === 'edit' ? (
                <Pencil className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
              ) : (
                <Trash2 className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
              )}
              <span>{mode === 'edit' ? 'Ordner bearbeiten' : 'Ordner löschen'}</span>
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              <span>{folder.name}</span>
              <span aria-hidden="true"> · </span>
              <span className="font-mono tabular-nums">
                {folder.entryCount} {folder.entryCount === 1 ? 'Eintrag' : 'Einträge'}
              </span>
              {folderShareCount > 0 && (
                <>
                  <span aria-hidden="true"> · </span>
                  <span>
                    {folderShareCount} aktive {folderShareCount === 1 ? 'Freigabe' : 'Freigaben'}
                  </span>
                </>
              )}
            </p>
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
        {mode === 'edit' ? (
          <form onSubmit={handleRenameSubmit} className="p-5 space-y-4">
            {error && (
              <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                {error}
              </div>
            )}

            <div className="space-y-1.5">
              <label
                htmlFor="folder-rename-input"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Neuer Ordnername
              </label>
              <input
                id="folder-rename-input"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                maxLength={64}
                autoFocus
                disabled={submitting}
                placeholder="z. B. Infrastruktur"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
              />
              <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span>Wird direkt in Ihrer KDBX4-Datenbank gespeichert.</span>
                <span className="font-mono tabular-nums">{name.trim().length}/64</span>
              </div>
            </div>

            {folderShareCount > 0 && (
              <p className="text-xs text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 rounded-md p-3">
                Der neue Ordnername wird automatisch auch in {folderShareCount} bestehenden{' '}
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
                {submitting ? 'Speichere…' : 'Speichern'}
              </button>
            </div>
          </form>
        ) : (
          <div className="p-5 space-y-4">
            {error && (
              <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                {error}
              </div>
            )}

            <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
              Möchten Sie den Ordner{' '}
              <strong className="font-semibold text-slate-900 dark:text-white">„{folder.name}“</strong> aus Ihrer
              KDBX4-Datenbank entfernen?
            </p>

            {folder.entryCount > 0 ? (
              <div className="space-y-2.5">
                {otherFolders.length > 0 && (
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
                          {folder.entryCount === 1
                            ? 'Eintrag behalten und verschieben (empfohlen)'
                            : `Alle ${folder.entryCount} Einträge behalten und verschieben (empfohlen)`}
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
                              {otherFolders.map((f) => (
                                <option key={f.id} value={f.id}>
                                  {f.name} ({f.entryCount})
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
                        {folder.entryCount === 1
                          ? 'dem enthaltenen Eintrag'
                          : `allen ${folder.entryCount} Einträgen`}{' '}
                        löschen
                      </div>
                      <p className="text-[11px] text-slate-600 dark:text-slate-400">
                        Ordner und Einträge werden in den KDBX4-Papierkorb verschoben und können dort wiederhergestellt
                        oder endgültig gelöscht werden.
                      </p>
                    </div>
                  </div>
                </label>
              </div>
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Dieser Ordner ist leer und wird in den KDBX4-Papierkorb verschoben.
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
                  : folder.entryCount > 0 && deleteStrategy === 'move'
                    ? 'Verschieben & löschen'
                    : 'Ordner löschen'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
