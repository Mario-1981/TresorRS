import React, { useEffect, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Eye,
  EyeOff,
  History,
  Paperclip,
  RotateCcw,
  Trash2,
} from 'lucide-react';
import { api } from '../api';
import type { VaultEntry, VaultHistoryItem, VaultPayload } from '../types';
import { formatDateTime } from '../utils/password';

interface EntryHistoryPanelProps {
  entry: VaultEntry;
  readOnly?: boolean;
  compact?: boolean;
  onVaultUpdated: (
    vault: VaultPayload,
    message?: string,
    action?: 'restore' | 'delete' | 'clear'
  ) => void;
}

function getChangedLabels(entry: VaultEntry, item: VaultHistoryItem): string[] {
  const diffs: string[] = [];
  if (item.title !== entry.title) diffs.push('Titel');
  if (item.username !== entry.username) diffs.push('Benutzername');
  if (item.password !== entry.password) diffs.push('Passwort');
  if (item.url !== entry.url) diffs.push('URL');
  if (item.notes !== entry.notes) diffs.push('Notizen');
  if (item.totpSecret !== entry.totpSecret) diffs.push('2FA');
  const curTags = [...entry.tags].sort().join('\u0000');
  const histTags = [...item.tags].sort().join('\u0000');
  if (curTags !== histTags) diffs.push('Tags');
  const curFields = entry.customFields
    .map((f) => `${f.key}=${f.value}`)
    .sort()
    .join('\u0000');
  const histFields = item.customFields
    .map((f) => `${f.key}=${f.value}`)
    .sort()
    .join('\u0000');
  if (curFields !== histFields) diffs.push('Attribute');
  const curAtts = entry.attachments
    .filter((a) => !a.isKeeAgentSettings)
    .map((a) => a.name)
    .sort()
    .join('\u0000');
  const histAtts = [...item.attachmentNames].sort().join('\u0000');
  if (curAtts !== histAtts) diffs.push('Anhänge');
  return diffs;
}

export function EntryHistoryPanel({
  entry,
  readOnly = false,
  compact = false,
  onVaultUpdated,
}: EntryHistoryPanelProps) {
  const [expandedIndex, setExpandedIndex] = useState<number | null>(null);
  const [revealedPasswords, setRevealedPasswords] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [confirmDeleteIndex, setConfirmDeleteIndex] = useState<number | null>(null);
  const [confirmClearAll, setConfirmClearAll] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setExpandedIndex(null);
    setRevealedPasswords({});
    setConfirmDeleteIndex(null);
    setConfirmClearAll(false);
    setError(null);
  }, [entry.id]);

  const copyValue = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      setError('Zwischenablage nicht verfügbar');
    }
  };

  const toggleReveal = (key: string) => {
    setRevealedPasswords((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleRestore = async (item: VaultHistoryItem) => {
    setError(null);
    setBusy(true);
    try {
      const res = await api.restoreEntryHistory(entry.id, item.index);
      setExpandedIndex(null);
      setConfirmDeleteIndex(null);
      onVaultUpdated(
        res.vault,
        `Version vom ${formatDateTime(item.modifiedAt)} wiederhergestellt (vorheriger Stand wurde im Verlauf archiviert).`,
        'restore'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Wiederherstellen fehlgeschlagen');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteItem = async (item: VaultHistoryItem) => {
    setError(null);
    setBusy(true);
    try {
      const res = await api.deleteEntryHistoryItem(entry.id, item.index);
      setConfirmDeleteIndex(null);
      if (expandedIndex === item.index) {
        setExpandedIndex(null);
      }
      onVaultUpdated(
        res.vault,
        `Verlaufsversion vom ${formatDateTime(item.modifiedAt)} gelöscht.`,
        'delete'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Version konnte nicht gelöscht werden');
    } finally {
      setBusy(false);
    }
  };

  const handleClearAll = async () => {
    setError(null);
    setBusy(true);
    try {
      const res = await api.clearEntryHistory(entry.id);
      setConfirmClearAll(false);
      setExpandedIndex(null);
      onVaultUpdated(
        res.vault,
        `Änderungsverlauf geleert (${res.removedCount} ${
          res.removedCount === 1 ? 'Version' : 'Versionen'
        } entfernt).`,
        'clear'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verlauf konnte nicht geleert werden');
    } finally {
      setBusy(false);
    }
  };

  if (entry.history.length === 0) {
    return (
      <div className="p-4 text-xs text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-1">
        <div className="flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-300">
          <History className="w-3.5 h-3.5 text-slate-400" />
          <span>Noch keine älteren Versionen vorhanden</span>
        </div>
        <p className="leading-relaxed">
          Sobald Sie diesen Eintrag bearbeiten und speichern, wird der vorherige Zustand automatisch im
          KDBX4-Verlauf (KeePassXC-kompatibel) archiviert.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-2.5 text-xs">
      {error && (
        <div className="p-2.5 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
          {error}
        </div>
      )}

      {!compact && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-slate-500 dark:text-slate-400">
            Klicken Sie auf eine Version, um alte Zugangsdaten einzusehen, zu kopieren oder wiederherzustellen.
          </p>
          {!readOnly && (
            <div className="flex items-center gap-2 shrink-0">
              {confirmClearAll ? (
                <>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleClearAll()}
                    className="px-2.5 py-1 text-xs font-medium text-white bg-red-600 hover:bg-red-700 rounded-md whitespace-nowrap disabled:opacity-50"
                  >
                    {busy ? 'Lösche…' : 'Alle Versionen löschen'}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => setConfirmClearAll(false)}
                    className="px-2 py-1 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                  >
                    Abbrechen
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => setConfirmClearAll(true)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-red-700 dark:text-red-400 hover:underline whitespace-nowrap disabled:opacity-50"
                >
                  <Trash2 className="w-3 h-3" />
                  <span>Verlauf leeren</span>
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {compact && !readOnly && (
        <div className="flex items-center justify-end gap-2">
          {confirmClearAll ? (
            <>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleClearAll()}
                className="px-2 py-1 text-[11px] font-medium text-white bg-red-600 hover:bg-red-700 rounded whitespace-nowrap disabled:opacity-50"
              >
                {busy ? 'Lösche…' : 'Alle löschen'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => setConfirmClearAll(false)}
                className="px-1.5 py-1 text-[11px] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
              >
                Abbrechen
              </button>
            </>
          ) : (
            <button
              type="button"
              disabled={busy}
              onClick={() => setConfirmClearAll(true)}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-red-700 dark:text-red-400 hover:underline whitespace-nowrap disabled:opacity-50"
            >
              <Trash2 className="w-3 h-3" />
              <span>Verlauf leeren</span>
            </button>
          )}
        </div>
      )}

      <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
        {entry.history.map((item) => {
          const isOpen = expandedIndex === item.index;
          const versionNumber = item.index + 1;
          const diffs = getChangedLabels(entry, item);
          const pwKey = `hist-pw-${item.index}`;
          const totpKey = `hist-totp-${item.index}`;
          const isPwShown = Boolean(revealedPasswords[pwKey]);
          const isTotpShown = Boolean(revealedPasswords[totpKey]);
          const isConfirmingDelete = confirmDeleteIndex === item.index;

          return (
            <div key={`${item.index}-${item.modifiedAt}`} className="bg-slate-50/70 dark:bg-slate-950/70">
              <button
                type="button"
                onClick={() => {
                  setExpandedIndex(isOpen ? null : item.index);
                  setConfirmDeleteIndex(null);
                }}
                className="w-full px-3 py-2.5 flex items-center justify-between gap-2 text-left hover:bg-slate-100/80 dark:hover:bg-slate-900/80 transition-colors"
              >
                <div className="flex items-start gap-2 min-w-0">
                  {isOpen ? (
                    <ChevronDown className="w-3.5 h-3.5 text-slate-400 mt-0.5 shrink-0" />
                  ) : (
                    <ChevronRight className="w-3.5 h-3.5 text-slate-400 mt-0.5 shrink-0" />
                  )}
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                        v{versionNumber}
                      </span>
                      <span className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {item.title}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      {item.username && <span className="font-mono truncate max-w-[160px]">{item.username}</span>}
                      {diffs.length > 0 && (
                        <>
                          {item.username && <span aria-hidden="true">·</span>}
                          <span className="text-blue-700 dark:text-blue-400">
                            Geändert: {diffs.slice(0, 3).join(', ')}
                            {diffs.length > 3 ? ` +${diffs.length - 3}` : ''}
                          </span>
                        </>
                      )}
                    </div>
                  </div>
                </div>
                <span className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                  {formatDateTime(item.modifiedAt)}
                </span>
              </button>

              {isOpen && (
                <div className="px-3 pb-3 pt-2 border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-2.5">
                  {/* Username */}
                  {item.username && (
                    <div className="space-y-0.5">
                      <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                        <span>Benutzername</span>
                        {item.username !== entry.username && (
                          <span className="text-amber-700 dark:text-amber-400 font-medium">Abweichend</span>
                        )}
                      </div>
                      <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded">
                        <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                          {item.username}
                        </span>
                        <button
                          type="button"
                          onClick={() => void copyValue(`hist-user-${item.index}`, item.username)}
                          className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                          title="Benutzername kopieren"
                        >
                          {copiedKey === `hist-user-${item.index}` ? (
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    </div>
                  )}

                  {/* Password */}
                  {item.password && (
                    <div className="space-y-0.5">
                      <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                        <span>Passwort (damals)</span>
                        {item.password !== entry.password && (
                          <span className="text-amber-700 dark:text-amber-400 font-medium">Abweichend</span>
                        )}
                      </div>
                      <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded">
                        <span className="font-mono text-slate-900 dark:text-slate-100 break-all">
                          {isPwShown ? item.password : '••••••••••••••••••••'}
                        </span>
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            onClick={() => toggleReveal(pwKey)}
                            className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                            title={isPwShown ? 'Verbergen' : 'Anzeigen'}
                          >
                            {isPwShown ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                          </button>
                          <button
                            type="button"
                            onClick={() => void copyValue(pwKey, item.password)}
                            className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                            title="Altes Passwort kopieren"
                          >
                            {copiedKey === pwKey ? (
                              <Check className="w-3.5 h-3.5 text-emerald-600" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* URL */}
                  {item.url && (
                    <div className="space-y-0.5">
                      <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                        <span>URL</span>
                        {item.url !== entry.url && (
                          <span className="text-amber-700 dark:text-amber-400 font-medium">Abweichend</span>
                        )}
                      </div>
                      <div className="px-2.5 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded font-mono text-slate-800 dark:text-slate-200 truncate">
                        {item.url}
                      </div>
                    </div>
                  )}

                  {/* TOTP Secret */}
                  {item.totpSecret && (
                    <div className="space-y-0.5">
                      <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                        <span>2FA / TOTP-Geheimnis</span>
                        {item.totpSecret !== entry.totpSecret && (
                          <span className="text-amber-700 dark:text-amber-400 font-medium">Abweichend</span>
                        )}
                      </div>
                      <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded">
                        <span className="font-mono text-slate-900 dark:text-slate-100 break-all">
                          {isTotpShown ? item.totpSecret : '••••••••••••••••'}
                        </span>
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            onClick={() => toggleReveal(totpKey)}
                            className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                            title={isTotpShown ? 'Verbergen' : 'Anzeigen'}
                          >
                            {isTotpShown ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                          </button>
                          <button
                            type="button"
                            onClick={() => void copyValue(totpKey, item.totpSecret)}
                            className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                            title="TOTP-Geheimnis kopieren"
                          >
                            {copiedKey === totpKey ? (
                              <Check className="w-3.5 h-3.5 text-emerald-600" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Notes */}
                  {item.notes && (
                    <div className="space-y-0.5">
                      <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                        <span>Notizen</span>
                        {item.notes !== entry.notes && (
                          <span className="text-amber-700 dark:text-amber-400 font-medium">Abweichend</span>
                        )}
                      </div>
                      <p className="px-2.5 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded text-slate-700 dark:text-slate-300 whitespace-pre-wrap leading-relaxed max-h-32 overflow-y-auto">
                        {item.notes}
                      </p>
                    </div>
                  )}

                  {/* Custom Fields */}
                  {item.customFields.length > 0 && (
                    <div className="space-y-1">
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        Zusätzliche Eigenschaften ({item.customFields.length})
                      </span>
                      <div className="space-y-1">
                        {item.customFields.map((cf, cfIdx) => {
                          const cfKey = `hist-cf-${item.index}-${cfIdx}`;
                          const cfShown = !cf.protected || Boolean(revealedPasswords[cfKey]);
                          return (
                            <div
                              key={cfKey}
                              className="flex items-center justify-between gap-2 px-2.5 py-1 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded text-[11px]"
                            >
                              <span className="text-slate-500 dark:text-slate-400 shrink-0">{cf.key}</span>
                              <div className="flex items-center gap-1 min-w-0">
                                <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                                  {cfShown ? cf.value : '••••••••'}
                                </span>
                                {cf.protected && (
                                  <button
                                    type="button"
                                    onClick={() => toggleReveal(cfKey)}
                                    className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                                  >
                                    {cfShown ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                                  </button>
                                )}
                                <button
                                  type="button"
                                  onClick={() => void copyValue(cfKey, cf.value)}
                                  className="p-0.5 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                                >
                                  {copiedKey === cfKey ? (
                                    <Check className="w-3 h-3 text-emerald-600" />
                                  ) : (
                                    <Copy className="w-3 h-3" />
                                  )}
                                </button>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  {/* Tags / Attachments / Expiry metadata */}
                  {(item.tags.length > 0 || item.attachmentNames.length > 0 || (item.expires && item.expiryTime)) && (
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400 pt-0.5">
                      {item.tags.length > 0 && <span>Tags: {item.tags.join(', ')}</span>}
                      {item.attachmentNames.length > 0 && (
                        <span className="inline-flex items-center gap-1">
                          <Paperclip className="w-3 h-3" />
                          <span>{item.attachmentNames.join(', ')}</span>
                        </span>
                      )}
                      {item.expires && item.expiryTime && (
                        <span className="inline-flex items-center gap-1">
                          <Clock className="w-3 h-3" />
                          <span>Ablauf: {formatDateTime(item.expiryTime)}</span>
                        </span>
                      )}
                    </div>
                  )}

                  {/* Actions */}
                  {!readOnly && (
                    <div className="pt-2 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleRestore(item)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        <span>Diese Version wiederherstellen</span>
                      </button>

                      {isConfirmingDelete ? (
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleDeleteItem(item)}
                            className="px-2.5 py-1.5 text-xs font-medium text-white bg-red-600 hover:bg-red-700 rounded-md whitespace-nowrap disabled:opacity-50"
                          >
                            Endgültig löschen
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => setConfirmDeleteIndex(null)}
                            className="px-2 py-1.5 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                          >
                            Abbrechen
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => setConfirmDeleteIndex(item.index)}
                          className="inline-flex items-center gap-1 px-2 py-1.5 text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Version löschen</span>
                        </button>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
