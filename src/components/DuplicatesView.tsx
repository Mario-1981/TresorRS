import React, { useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  Pencil,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../api';
import type { VaultEntry, VaultEntryUpsertPayload, VaultPayload } from '../types';
import {
  evaluatePasswordStrength,
  formatDateTime,
  generateSecurePassword,
  isSafeHttpUrl,
} from '../utils/password';
import { EntryEditorModal } from './EntryEditorModal';
import { getFolderSubtreeIds } from '../utils/folders';

interface DuplicatesViewProps {
  vault: VaultPayload | null;
  loading: boolean;
  onVaultUpdated: (vault: VaultPayload) => void;
  onOpenEntryInVault: (entry: VaultEntry) => void;
  onOpenVault: () => void;
}

interface DuplicateGroup {
  id: string;
  password: string;
  entries: VaultEntry[];
  folderNames: string[];
  strength: ReturnType<typeof evaluatePasswordStrength>;
}

function buildUpdatePayloadWithNewPassword(entry: VaultEntry, newPassword: string): VaultEntryUpsertPayload {
  return {
    folderId: entry.folderId,
    title: entry.title,
    username: entry.username,
    password: newPassword,
    url: entry.url,
    notes: entry.notes,
    tags: entry.tags,
    totpSecret: entry.totpSecret,
    isFavorite: entry.isFavorite,
    expires: entry.expires,
    expiryTime: entry.expiryTime,
    overrideUrl: entry.overrideUrl,
    customFields: entry.customFields,
    autoType: entry.autoType,
    passkey: entry.passkey,
  };
}

export function DuplicatesView({
  vault,
  loading,
  onVaultUpdated,
  onOpenEntryInVault,
  onOpenVault,
}: DuplicatesViewProps) {
  const [search, setSearch] = useState('');
  const [folderFilter, setFolderFilter] = useState<string>('all');
  const [revealedGroups, setRevealedGroups] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [rotatingEntryId, setRotatingEntryId] = useState<string | null>(null);
  const [editingEntry, setEditingEntry] = useState<VaultEntry | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [rotatedNotice, setRotatedNotice] = useState<{
    entryTitle: string;
    newPassword: string;
  } | null>(null);

  const allDuplicateGroups = useMemo<DuplicateGroup[]>(() => {
    if (!vault) return [];
    const byPassword = new Map<string, VaultEntry[]>();
    for (const entry of vault.entries) {
      if (!entry.password) continue;
      const list = byPassword.get(entry.password);
      if (list) {
        list.push(entry);
      } else {
        byPassword.set(entry.password, [entry]);
      }
    }

    const groups: DuplicateGroup[] = [];
    let idx = 0;
    for (const [password, entries] of byPassword.entries()) {
      if (entries.length < 2) continue;
      idx += 1;
      const sortedEntries = [...entries].sort((a, b) => a.title.localeCompare(b.title, 'de'));
      const folderNames = Array.from(new Set(sortedEntries.map((e) => e.folderName))).sort((a, b) =>
        a.localeCompare(b, 'de')
      );
      groups.push({
        id: `dup-${idx}`,
        password,
        entries: sortedEntries,
        folderNames,
        strength: evaluatePasswordStrength(password),
      });
    }

    return groups.sort((a, b) => {
      if (b.entries.length !== a.entries.length) return b.entries.length - a.entries.length;
      return (a.entries[0]?.title || '').localeCompare(b.entries[0]?.title || '', 'de');
    });
  }, [vault]);

  const filteredGroups = useMemo(() => {
    const q = search.trim().toLowerCase();
    const subtreeIds =
      vault && folderFilter !== 'all' ? getFolderSubtreeIds(vault.folders, folderFilter) : null;
    return allDuplicateGroups.filter((group) => {
      const folderMatch =
        folderFilter === 'all' ||
        group.entries.some((e) => (subtreeIds ? subtreeIds.has(e.folderId) : e.folderId === folderFilter));
      if (!folderMatch) return false;
      if (!q) return true;
      return group.entries.some(
        (e) =>
          e.title.toLowerCase().includes(q) ||
          e.username.toLowerCase().includes(q) ||
          e.url.toLowerCase().includes(q) ||
          e.folderName.toLowerCase().includes(q)
      );
    });
  }, [allDuplicateGroups, search, folderFilter, vault]);

  const totalAffectedEntries = useMemo(
    () => allDuplicateGroups.reduce((sum, g) => sum + g.entries.length, 0),
    [allDuplicateGroups]
  );

  const maxReuseCount = useMemo(
    () => allDuplicateGroups.reduce((max, g) => Math.max(max, g.entries.length), 0),
    [allDuplicateGroups]
  );

  const copyValue = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((curr) => (curr === key ? null : curr)), 2000);
    } catch {
      // Clipboard unavailable
    }
  };

  const handleGenerateUniquePassword = async (entry: VaultEntry) => {
    if (!vault) return;
    setError(null);
    setRotatingEntryId(entry.id);
    try {
      const existingPasswords = new Set(vault.entries.map((e) => e.password).filter(Boolean));
      let nextPassword = generateSecurePassword({
        length: 20,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
      });
      let attempts = 0;
      while (existingPasswords.has(nextPassword) && attempts < 10) {
        nextPassword = generateSecurePassword({
          length: 20,
          uppercase: true,
          lowercase: true,
          digits: true,
          symbols: true,
        });
        attempts += 1;
      }

      const payload = buildUpdatePayloadWithNewPassword(entry, nextPassword);
      const res = await api.updateEntry(entry.id, payload);
      onVaultUpdated(res.vault);
      setRotatedNotice({ entryTitle: entry.title, newPassword: nextPassword });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passwort konnte nicht aktualisiert werden');
    } finally {
      setRotatingEntryId(null);
    }
  };

  if (loading && !vault) {
    return (
      <div className="space-y-4">
        <div className="h-24 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
        <div className="h-72 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <h1 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
            Doppelte Passworteinträge
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Übersicht aller Einträge in Ihrem KDBX4-Tresor, die dasselbe Passwort verwenden. Ersetzen Sie mehrfach
            genutzte Zugangsdaten direkt durch eindeutige Passwörter.
          </p>
        </div>
      </div>

      {error && (
        <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md flex items-center justify-between gap-4">
          <span>{error}</span>
          <button type="button" onClick={() => setError(null)} className="underline whitespace-nowrap shrink-0">
            Schließen
          </button>
        </div>
      )}

      {rotatedNotice && (
        <div className="p-3.5 text-xs text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900 rounded-md flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5 min-w-0">
            <div>
              Neues eindeutiges Passwort für <strong className="font-medium">„{rotatedNotice.entryTitle}“</strong> in
              Ihrer KDBX4-Datei gespeichert.
            </div>
            <div className="text-[11px] text-emerald-800 dark:text-emerald-300">
              Denken Sie daran, das neue Passwort auch beim zugehörigen Dienst zu hinterlegen.
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void copyValue('rotated-notice', rotatedNotice.newPassword)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-emerald-900 dark:text-emerald-100 bg-white dark:bg-slate-900 border border-emerald-300 dark:border-emerald-800 hover:bg-emerald-100/70 dark:hover:bg-slate-800 rounded-md whitespace-nowrap"
            >
              {copiedKey === 'rotated-notice' ? (
                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
              <span>{copiedKey === 'rotated-notice' ? 'Kopiert' : 'Neues Passwort kopieren'}</span>
            </button>
            <button
              type="button"
              onClick={() => setRotatedNotice(null)}
              className="underline whitespace-nowrap"
            >
              Schließen
            </button>
          </div>
        </div>
      )}

      {/* Summary Strip */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg grid sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Betroffene Einträge</div>
          <div
            className={`text-2xl font-mono font-semibold tabular-nums ${
              totalAffectedEntries > 0
                ? 'text-amber-700 dark:text-amber-400'
                : 'text-emerald-700 dark:text-emerald-400'
            }`}
          >
            {totalAffectedEntries}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            von <span className="font-mono tabular-nums">{vault?.entries.length ?? 0}</span> Tresoreinträgen gesamt
          </div>
        </div>
        <div className="p-4 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Mehrfach genutzte Passwörter</div>
          <div className="text-2xl font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
            {allDuplicateGroups.length}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            Identische Passwort-Gruppen
          </div>
        </div>
        <div className="p-4 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Höchste Mehrfachnutzung</div>
          <div className="text-2xl font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
            {maxReuseCount > 0 ? `${maxReuseCount}×` : '0×'}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            Maximale Einträge mit identischem Passwort
          </div>
        </div>
      </div>

      {/* Empty State — Clean Vault */}
      {allDuplicateGroups.length === 0 ? (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-12 text-center space-y-3">
          <CheckCircle2 className="w-8 h-8 text-emerald-600 dark:text-emerald-400 mx-auto" />
          <div className="space-y-1">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Keine doppelten Passwörter gefunden
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
              Alle Einträge mit hinterlegtem Passwort in Ihrem KDBX4-Tresor verwenden aktuell eindeutige Passwörter.
            </p>
          </div>
          <div className="pt-1">
            <button
              type="button"
              onClick={onOpenVault}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>Zurück zum Tresor</span>
            </button>
          </div>
        </div>
      ) : (
        <>
          {/* Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[240px] max-w-md">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Nach Titel, Benutzername, URL oder Ordner filtern…"
                className="w-full pl-9 pr-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
              />
            </div>

            {vault && vault.folders.length > 0 && (
              <select
                value={folderFilter}
                onChange={(e) => setFolderFilter(e.target.value)}
                aria-label="Nach Ordner filtern"
                className="px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md text-slate-700 dark:text-slate-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
              >
                <option value="all">Alle Ordner</option>
                {vault.folders.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.path}
                  </option>
                ))}
              </select>
            )}
          </div>

          {/* Duplicate Groups */}
          {filteredGroups.length === 0 ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-10 text-center text-xs text-slate-500 dark:text-slate-400">
              Keine doppelten Passwort-Gruppen entsprechen dem aktuellen Filter.
            </div>
          ) : (
            <div className="space-y-5">
              {filteredGroups.map((group, idx) => {
                const isRevealed = Boolean(revealedGroups[group.id]);
                const copyId = `grp-pw-${group.id}`;
                return (
                  <section
                    key={group.id}
                    className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden"
                  >
                    {/* Group Header */}
                    <div className="px-5 py-3.5 bg-slate-50/80 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
                          <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900 dark:text-white">
                            <ShieldAlert className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                            <span>Passwort-Gruppe #{idx + 1}</span>
                          </span>
                          <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
                            ·
                          </span>
                          <span className="font-mono tabular-nums font-medium text-amber-700 dark:text-amber-400">
                            {group.entries.length}× verwendet
                          </span>
                          <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
                            ·
                          </span>
                          <span
                            className={`font-medium ${
                              group.strength.tone === 'strong'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : group.strength.tone === 'medium'
                                  ? 'text-amber-700 dark:text-amber-400'
                                  : 'text-red-700 dark:text-red-400'
                            }`}
                          >
                            {group.strength.label} ({group.password.length} Zeichen)
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          Betroffene Ordner: {group.folderNames.join(', ')}
                        </div>
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <code className="px-2.5 py-1 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded text-slate-800 dark:text-slate-200 max-w-[200px] truncate">
                          {isRevealed ? group.password : '••••••••••••'}
                        </code>
                        <button
                          type="button"
                          onClick={() =>
                            setRevealedGroups((prev) => ({ ...prev, [group.id]: !prev[group.id] }))
                          }
                          className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-white border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 rounded hover:bg-slate-100 dark:hover:bg-slate-800"
                          title={isRevealed ? 'Passwort verbergen' : 'Passwort anzeigen'}
                          aria-label={isRevealed ? 'Passwort verbergen' : 'Passwort anzeigen'}
                        >
                          {isRevealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                        </button>
                        <button
                          type="button"
                          onClick={() => void copyValue(copyId, group.password)}
                          className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-white border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 rounded hover:bg-slate-100 dark:hover:bg-slate-800"
                          title="Passwort kopieren"
                          aria-label="Passwort kopieren"
                        >
                          {copiedKey === copyId ? (
                            <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    </div>

                    {/* Entries Table */}
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                            <th className="py-2.5 px-5">Titel</th>
                            <th className="py-2.5 px-4">Ordner</th>
                            <th className="py-2.5 px-4">Benutzername</th>
                            <th className="py-2.5 px-4">URL</th>
                            <th className="py-2.5 px-4 text-right">Geändert am</th>
                            <th className="py-2.5 px-5 text-right">Aktionen</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                          {group.entries.map((entry) => {
                            const isRotating = rotatingEntryId === entry.id;
                            return (
                              <tr
                                key={entry.id}
                                className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                              >
                                <td className="py-3 px-5 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                                  {entry.title}
                                </td>
                                <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                                  {entry.folderName}
                                </td>
                                <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-300 max-w-[180px] truncate">
                                  {entry.username || '—'}
                                </td>
                                <td className="py-3 px-4 text-slate-600 dark:text-slate-300 max-w-[200px] truncate">
                                  {entry.url && isSafeHttpUrl(entry.url) ? (
                                    <a
                                      href={entry.url}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="inline-flex items-center gap-1 text-blue-700 dark:text-blue-400 hover:underline"
                                    >
                                      <span className="truncate">{entry.url}</span>
                                      <ExternalLink className="w-3 h-3 shrink-0" />
                                    </a>
                                  ) : (
                                    <span>{entry.url || '—'}</span>
                                  )}
                                </td>
                                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                                  {formatDateTime(entry.updatedAt).split(',')[0]}
                                </td>
                                <td className="py-3 px-5 text-right whitespace-nowrap">
                                  <div className="inline-flex items-center gap-1.5">
                                    <button
                                      type="button"
                                      disabled={isRotating}
                                      onClick={() => void handleGenerateUniquePassword(entry)}
                                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-blue-800 dark:text-blue-300 border border-blue-200 dark:border-blue-800 hover:bg-blue-50 dark:hover:bg-blue-950/40 disabled:opacity-60 rounded transition-colors whitespace-nowrap shrink-0"
                                      title="Zufälliges eindeutiges Passwort generieren und speichern"
                                    >
                                      <RefreshCw className={`w-3 h-3 ${isRotating ? 'animate-spin' : ''}`} />
                                      <span>{isRotating ? 'Ändert…' : 'Neues Passwort'}</span>
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => setEditingEntry(entry)}
                                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded transition-colors whitespace-nowrap shrink-0"
                                      title="Eintrag bearbeiten"
                                    >
                                      <Pencil className="w-3 h-3" />
                                      <span>Bearbeiten</span>
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => onOpenEntryInVault(entry)}
                                      className="px-2 py-1 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:underline whitespace-nowrap shrink-0"
                                    >
                                      Im Tresor
                                    </button>
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </section>
                );
              })}
            </div>
          )}
        </>
      )}

      {editingEntry && vault && (
        <EntryEditorModal
          folders={vault.folders}
          defaultFolderId={editingEntry.folderId}
          editingEntry={editingEntry}
          onClose={() => setEditingEntry(null)}
          onSaved={(_entryId, updatedVault) => {
            onVaultUpdated(updatedVault);
            setEditingEntry(null);
          }}
        />
      )}
    </div>
  );
}
