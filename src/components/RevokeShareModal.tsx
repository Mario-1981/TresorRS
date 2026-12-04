import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Paperclip,
  RefreshCw,
  ShieldAlert,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { api } from '../api';
import type {
  GeneratedSshKeyResponse,
  OutgoingShare,
  RevokeShareEntryPlan,
  RevokeShareEntryRotationPayload,
  RevokeSharePlan,
  RevokeShareResult,
  VaultPasskey,
} from '../types';
import { formatBytes, generateSecurePassword, isSafeHttpUrl } from '../utils/password';

interface RevokeShareModalProps {
  share: OutgoingShare;
  onClose: () => void;
  onRevoked: (result: RevokeShareResult, share: OutgoingShare) => void;
}

interface AttachmentRotationDraft {
  action: 'none' | 'replace' | 'remove';
  newName?: string;
  contentBase64?: string;
  sizeBytes?: number;
}

interface EntryRotationDraft {
  newPassword: string;
  revealPassword: boolean;
  newTotpSecret: string;
  clearTotp: boolean;
  customFields: Record<string, string>;
  newSshKey: GeneratedSshKeyResponse | null;
  newPasskey: VaultPasskey | null;
  attachments: Record<string, AttachmentRotationDraft>;
}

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

function emptyDraft(): EntryRotationDraft {
  return {
    newPassword: '',
    revealPassword: true,
    newTotpSecret: '',
    clearTotp: false,
    customFields: {},
    newSshKey: null,
    newPasskey: null,
    attachments: {},
  };
}

export function RevokeShareModal({ share, onClose, onRevoked }: RevokeShareModalProps) {
  const [plan, setPlan] = useState<RevokeSharePlan | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [drafts, setDrafts] = useState<Record<string, EntryRotationDraft>>({});
  const [generatingKey, setGeneratingKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [step, setStep] = useState<'rotate' | 'skip-warning'>('rotate');
  const [skipModeChoice, setSkipModeChoice] = useState<'skip_all' | 'save_partial'>('skip_all');
  const [confirmSkipChecked, setConfirmSkipChecked] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    api
      .getShareRevokePlan(share.id)
      .then((res) => {
        if (cancelled) return;
        setPlan(res);
        const initial: Record<string, EntryRotationDraft> = {};
        for (const entry of res.entries) {
          initial[entry.entryId] = emptyDraft();
        }
        setDrafts(initial);
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Widerruf-Prüfung konnte nicht geladen werden');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [share.id]);

  const updateDraft = (entryId: string, updater: (prev: EntryRotationDraft) => EntryRotationDraft) => {
    setDrafts((prev) => ({
      ...prev,
      [entryId]: updater(prev[entryId] || emptyDraft()),
    }));
  };

  const copyValue = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === key ? null : curr));
      }, 1800);
    } catch {
      setError('Kopieren in die Zwischenablage fehlgeschlagen');
    }
  };

  const stats = useMemo(() => {
    if (!plan) {
      return {
        preparedCount: 0,
        totalCount: 0,
        missingLabels: [] as Array<{ entryTitle: string; itemLabel: string }>,
      };
    }

    let preparedCount = 0;
    const missingLabels: Array<{ entryTitle: string; itemLabel: string }> = [];

    for (const entry of plan.entries) {
      const d = drafts[entry.entryId] || emptyDraft();

      if (entry.hasSharedPassword) {
        if (d.newPassword.length > 0) preparedCount++;
        else missingLabels.push({ entryTitle: entry.title, itemLabel: 'Passwort' });
      }
      if (entry.hasSharedTotp) {
        if (d.clearTotp || d.newTotpSecret.trim().length > 0) preparedCount++;
        else missingLabels.push({ entryTitle: entry.title, itemLabel: '2FA / TOTP-Secret' });
      }
      for (const cf of entry.sharedProtectedCustomFields) {
        if ((d.customFields[cf.key] || '').length > 0) preparedCount++;
        else missingLabels.push({ entryTitle: entry.title, itemLabel: `Geschütztes Feld „${cf.key}“` });
      }
      if (entry.hasSharedSshKey) {
        if (d.newSshKey) preparedCount++;
        else missingLabels.push({ entryTitle: entry.title, itemLabel: `SSH-Schlüssel (${entry.sshAttachmentName || 'id_ed25519'})` });
      }
      if (entry.hasSharedPasskey) {
        if (d.newPasskey) preparedCount++;
        else missingLabels.push({ entryTitle: entry.title, itemLabel: `Passkey (${entry.passkeyRelyingParty || 'WebAuthn'})` });
      }
      for (const att of entry.sharedProtectedAttachments) {
        const a = d.attachments[att.name];
        if (a && (a.action === 'remove' || (a.action === 'replace' && a.contentBase64))) {
          preparedCount++;
        } else {
          missingLabels.push({ entryTitle: entry.title, itemLabel: `Geschützter Anhang „${att.name}“` });
        }
      }
    }

    return {
      preparedCount,
      totalCount: plan.totalProtectedItems,
      missingLabels,
    };
  }, [plan, drafts]);

  const handleGenerateAllPasswords = () => {
    if (!plan) return;
    setDrafts((prev) => {
      const next = { ...prev };
      for (const entry of plan.entries) {
        if (!entry.hasSharedPassword) continue;
        const curr = next[entry.entryId] || emptyDraft();
        next[entry.entryId] = {
          ...curr,
          newPassword: generateSecurePassword({
            length: 24,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
          }),
          revealPassword: true,
        };
      }
      return next;
    });
  };

  const handleGenerateSshKey = async (entry: RevokeShareEntryPlan) => {
    const key = `ssh:${entry.entryId}`;
    setGeneratingKey(key);
    setError(null);
    try {
      const comment = `${entry.username || 'user'}@${entry.title.toLowerCase().replace(/[^a-z0-9-]+/g, '-') || 'host'}`;
      const generated = await api.generateSshKey(comment);
      updateDraft(entry.entryId, (prev) => ({
        ...prev,
        newSshKey: {
          ...generated,
          attachmentName: entry.sshAttachmentName || generated.attachmentName,
        },
      }));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Neues SSH-Schlüsselpaar konnte nicht erzeugt werden');
    } finally {
      setGeneratingKey(null);
    }
  };

  const handleGeneratePasskey = async (entry: RevokeShareEntryPlan) => {
    const key = `pk:${entry.entryId}`;
    setGeneratingKey(key);
    setError(null);
    try {
      const rp = entry.passkeyRelyingParty || 'example.com';
      const user = entry.passkeyUsername || entry.username || 'user';
      const generated = await api.generatePasskey(rp, user);
      updateDraft(entry.entryId, (prev) => ({ ...prev, newPasskey: generated }));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Neuer Passkey konnte nicht erzeugt werden');
    } finally {
      setGeneratingKey(null);
    }
  };

  const handleReplaceAttachmentFile = async (entryId: string, attName: string, file: File) => {
    setError(null);
    if (file.size === 0 || file.size > MAX_ATTACHMENT_BYTES) {
      setError('Ersatzdatei muss zwischen 1 Byte und 5 MB groß sein.');
      return;
    }
    try {
      const contentBase64 = await readFileAsBase64(file);
      updateDraft(entryId, (prev) => ({
        ...prev,
        attachments: {
          ...prev.attachments,
          [attName]: {
            action: 'replace',
            newName: file.name,
            contentBase64,
            sizeBytes: file.size,
          },
        },
      }));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Datei konnte nicht gelesen werden');
    }
  };

  const buildRotationPayload = (): RevokeShareEntryRotationPayload[] => {
    if (!plan) return [];
    const out: RevokeShareEntryRotationPayload[] = [];
    for (const entry of plan.entries) {
      const d = drafts[entry.entryId];
      if (!d) continue;

      const customFields = entry.sharedProtectedCustomFields
        .map((cf) => ({ key: cf.key, newValue: d.customFields[cf.key] || '' }))
        .filter((cf) => cf.newValue.length > 0);

      const replaceAttachments: NonNullable<RevokeShareEntryRotationPayload['replaceAttachments']> = [];
      const removeAttachmentNames: string[] = [];

      for (const att of entry.sharedProtectedAttachments) {
        const ad = d.attachments[att.name];
        if (!ad) continue;
        if (ad.action === 'remove') {
          removeAttachmentNames.push(att.name);
        } else if (ad.action === 'replace' && ad.contentBase64) {
          replaceAttachments.push({
            name: att.name,
            newName: ad.newName,
            contentBase64: ad.contentBase64,
          });
        }
      }

      const payload: RevokeShareEntryRotationPayload = {
        entryId: entry.entryId,
        ...(entry.hasSharedPassword && d.newPassword ? { newPassword: d.newPassword } : {}),
        ...(entry.hasSharedTotp && d.clearTotp
          ? { clearTotp: true }
          : entry.hasSharedTotp && d.newTotpSecret.trim()
            ? { newTotpSecret: d.newTotpSecret.trim() }
            : {}),
        ...(customFields.length > 0 ? { customFields } : {}),
        ...(entry.hasSharedSshKey && d.newSshKey
          ? {
              newSshKey: {
                attachmentName: d.newSshKey.attachmentName,
                privateKeyPem: d.newSshKey.privateKeyPem,
                publicKey: d.newSshKey.publicKey,
              },
            }
          : {}),
        ...(entry.hasSharedPasskey && d.newPasskey ? { newPasskey: d.newPasskey } : {}),
        ...(replaceAttachments.length > 0 ? { replaceAttachments } : {}),
        ...(removeAttachmentNames.length > 0 ? { removeAttachmentNames } : {}),
      };

      const hasAny =
        Boolean(payload.newPassword) ||
        Boolean(payload.clearTotp) ||
        Boolean(payload.newTotpSecret) ||
        Boolean(payload.customFields?.length) ||
        Boolean(payload.newSshKey) ||
        Boolean(payload.newPasskey) ||
        Boolean(payload.replaceAttachments?.length) ||
        Boolean(payload.removeAttachmentNames?.length);

      if (hasAny) {
        out.push(payload);
      }
    }
    return out;
  };

  const handleSubmitFullRotate = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const rotations = buildRotationPayload();
      const res = await api.revokeShare(share.id, {
        mode: 'rotate',
        rotations,
      });
      onRevoked(res, share);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Widerruf mit Änderung fehlgeschlagen');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmitDirectRevoke = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const res = await api.revokeShare(share.id, {
        mode: 'skip',
        confirmSkipWarning: true,
      });
      onRevoked(res, share);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Freigabe konnte nicht widerrufen werden');
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmSkipSubmit = async () => {
    if (!confirmSkipChecked) return;
    setSubmitting(true);
    setError(null);
    try {
      if (skipModeChoice === 'save_partial' && stats.preparedCount > 0) {
        const res = await api.revokeShare(share.id, {
          mode: 'rotate',
          confirmSkipWarning: true,
          rotations: buildRotationPayload(),
        });
        onRevoked(res, share);
      } else {
        const res = await api.revokeShare(share.id, {
          mode: 'skip',
          confirmSkipWarning: true,
        });
        onRevoked(res, share);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Freigabe konnte nicht widerrufen werden');
    } finally {
      setSubmitting(false);
    }
  };

  const hasAnySharedPassword = Boolean(plan?.entries.some((e) => e.hasSharedPassword));
  const allPrepared = stats.totalCount > 0 && stats.preparedCount === stats.totalCount;

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-[1px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="revoke-share-title"
    >
      <div className="w-full max-w-3xl max-h-[90vh] flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg shadow-xl overflow-hidden">
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4 shrink-0">
          <div className="min-w-0">
            <h2
              id="revoke-share-title"
              className="text-base font-semibold text-slate-900 dark:text-white truncate"
            >
              {step === 'skip-warning'
                ? 'Sicherheitswarnung: Änderung überspringen'
                : `Freigabe widerrufen: ${share.sourceLabel}`}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
              Empfänger: {share.targetType === 'group' ? `Gruppe „${share.targetName}“` : share.targetName}
              {share.totalImports > 0 && (
                <>
                  {' '}
                  · <span className="font-mono tabular-nums">{share.totalImports}×</span> manuell importiert
                </>
              )}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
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

          {loading ? (
            <div className="space-y-3 py-4">
              <div className="h-14 bg-slate-100 dark:bg-slate-800 rounded-md animate-pulse" />
              <div className="h-32 bg-slate-100 dark:bg-slate-800 rounded-md animate-pulse" />
            </div>
          ) : !plan || plan.totalProtectedItems === 0 ? (
            <div className="space-y-3">
              <p className="text-sm text-slate-800 dark:text-slate-200">
                {plan && !plan.sourceAvailable
                  ? 'Der ursprünglich geteilte Eintrag bzw. Ordner ist in Ihrem Tresor nicht mehr vorhanden.'
                  : 'Diese Freigabe enthält keine geteilten geschützten Geheimnisse, die rotiert werden müssten.'}
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Mit dem Widerrufen wird die Freigabe sofort aus dem Bereich „Freigaben“ der bisherigen Empfänger
                entfernt.
              </p>
            </div>
          ) : step === 'rotate' ? (
            <>
              {/* Context Notice */}
              <div className="p-4 bg-amber-50/80 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 rounded-md space-y-1.5 text-xs">
                <div className="flex items-center gap-2 font-semibold text-amber-950 dark:text-amber-200">
                  <ShieldAlert className="w-4 h-4 text-amber-700 dark:text-amber-400 shrink-0" />
                  <span>Geteilte geschützte Daten vor dem Widerruf ändern</span>
                </div>
                <p className="text-amber-900 dark:text-amber-200/90 leading-relaxed">
                  Der bisherige Empfänger hatte Lesezugriff auf diese Freigabe
                  {share.totalImports > 0
                    ? ` und hat sie ${share.totalImports}× in eine eigene KDBX4-Datei kopiert`
                    : ''}
                  . Nachfolgend werden <strong>ausschließlich die geschützten Felder</strong> angezeigt, die Sie
                  tatsächlich geteilt haben — nicht geteilte Geheimnisse bleiben unberührt. Die bisherigen Werte
                  werden automatisch im KeePassXC-Verlauf Ihres Eintrags archiviert.
                </p>
              </div>

              {/* Progress + Bulk Password Action */}
              <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
                <div className="text-xs text-slate-600 dark:text-slate-300">
                  Fortschritt:{' '}
                  <strong className="font-mono tabular-nums text-slate-900 dark:text-white">
                    {stats.preparedCount} / {stats.totalCount}
                  </strong>{' '}
                  geteilte geschützte Elemente vorbereitet
                </div>

                {hasAnySharedPassword && (
                  <button
                    type="button"
                    onClick={handleGenerateAllPasswords}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-blue-700 dark:text-blue-400 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-blue-50/70 dark:hover:bg-blue-950/30 rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>
                      {plan.entries.filter((e) => e.hasSharedPassword).length > 1
                        ? 'Alle Passwörter neu generieren'
                        : 'Starkes Passwort generieren'}
                    </span>
                  </button>
                )}
              </div>

              {/* Per-Entry Shared Protected Items */}
              <div className="space-y-5">
                {plan.entries.map((entry) => {
                  const d = drafts[entry.entryId] || emptyDraft();
                  return (
                    <div
                      key={entry.entryId}
                      className="border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden"
                    >
                      {/* Entry Header */}
                      <div className="px-4 py-2.5 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-slate-900 dark:text-white truncate">
                            {entry.title}
                          </div>
                          <div className="flex flex-wrap items-center gap-x-2 text-[11px] text-slate-500 dark:text-slate-400">
                            {entry.username && <span className="font-mono">{entry.username}</span>}
                            {entry.url && isSafeHttpUrl(entry.url) && (
                              <>
                                {entry.username && <span aria-hidden="true">·</span>}
                                <a
                                  href={entry.url}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-flex items-center gap-1 text-blue-700 dark:text-blue-400 hover:underline font-mono truncate max-w-[260px]"
                                >
                                  <span className="truncate">{entry.url}</span>
                                  <ExternalLink className="w-3 h-3 shrink-0" />
                                </a>
                              </>
                            )}
                          </div>
                        </div>
                        <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                          {entry.protectedItemCount}{' '}
                          {entry.protectedItemCount === 1 ? 'geteiltes Geheimnis' : 'geteilte Geheimnisse'}
                        </span>
                      </div>

                      <div className="p-4 space-y-4">
                        {/* 1. Shared Password */}
                        {entry.hasSharedPassword && (
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between gap-2 text-xs">
                              <label
                                htmlFor={`rot-pw-${entry.entryId}`}
                                className="inline-flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-200"
                              >
                                <KeyRound className="w-3.5 h-3.5 text-slate-500" />
                                <span>Neues Passwort</span>
                              </label>
                              <span
                                className={`text-[11px] font-medium ${
                                  d.newPassword.length > 0
                                    ? 'text-emerald-700 dark:text-emerald-400'
                                    : 'text-amber-700 dark:text-amber-400'
                                }`}
                              >
                                {d.newPassword.length > 0 ? 'Vorbereitet' : 'Änderung empfohlen'}
                              </span>
                            </div>
                            <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
                              <div className="relative flex-1 min-w-[200px]">
                                <input
                                  id={`rot-pw-${entry.entryId}`}
                                  type={d.revealPassword ? 'text' : 'password'}
                                  value={d.newPassword}
                                  onChange={(e) =>
                                    updateDraft(entry.entryId, (prev) => ({
                                      ...prev,
                                      newPassword: e.target.value,
                                    }))
                                  }
                                  placeholder="Neues Passwort eingeben oder generieren…"
                                  autoComplete="new-password"
                                  className="w-full pl-3 pr-16 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                                />
                                <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-1">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      updateDraft(entry.entryId, (prev) => ({
                                        ...prev,
                                        revealPassword: !prev.revealPassword,
                                      }))
                                    }
                                    className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                                    aria-label={d.revealPassword ? 'Passwort verbergen' : 'Passwort anzeigen'}
                                  >
                                    {d.revealPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                                  </button>
                                  {d.newPassword && (
                                    <button
                                      type="button"
                                      onClick={() => void copyValue(`pw-${entry.entryId}`, d.newPassword)}
                                      className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                                      aria-label="Neues Passwort kopieren"
                                    >
                                      {copiedKey === `pw-${entry.entryId}` ? (
                                        <Check className="w-3.5 h-3.5 text-emerald-600" />
                                      ) : (
                                        <Copy className="w-3.5 h-3.5" />
                                      )}
                                    </button>
                                  )}
                                </div>
                              </div>
                              <button
                                type="button"
                                onClick={() =>
                                  updateDraft(entry.entryId, (prev) => ({
                                    ...prev,
                                    newPassword: generateSecurePassword({
                                      length: 24,
                                      uppercase: true,
                                      lowercase: true,
                                      digits: true,
                                      symbols: true,
                                    }),
                                    revealPassword: true,
                                  }))
                                }
                                className="inline-flex items-center gap-1 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-700 rounded-md whitespace-nowrap shrink-0"
                              >
                                <RefreshCw className="w-3 h-3" />
                                <span>Generieren</span>
                              </button>
                            </div>
                          </div>
                        )}

                        {/* 2. Shared TOTP */}
                        {entry.hasSharedTotp && (
                          <div className="space-y-2 pt-3 border-t border-slate-200 dark:border-slate-800">
                            <div className="flex items-center justify-between gap-2 text-xs">
                              <span className="font-medium text-slate-800 dark:text-slate-200">
                                2FA / TOTP-Secret (geteilt)
                              </span>
                              <span
                                className={`text-[11px] font-medium ${
                                  d.clearTotp || d.newTotpSecret.trim().length > 0
                                    ? 'text-emerald-700 dark:text-emerald-400'
                                    : 'text-amber-700 dark:text-amber-400'
                                }`}
                              >
                                {d.clearTotp
                                  ? 'Wird entfernt'
                                  : d.newTotpSecret.trim()
                                    ? 'Neues Secret bereit'
                                    : 'Änderung empfohlen'}
                              </span>
                            </div>
                            <input
                              type="text"
                              disabled={d.clearTotp}
                              value={d.newTotpSecret}
                              onChange={(e) =>
                                updateDraft(entry.entryId, (prev) => ({
                                  ...prev,
                                  newTotpSecret: e.target.value,
                                }))
                              }
                              placeholder="Neues Base32-Secret oder otpauth://-URI vom Zieldienst einfügen…"
                              className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 disabled:opacity-50 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                            />
                            <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
                              <input
                                type="checkbox"
                                checked={d.clearTotp}
                                onChange={(e) =>
                                  updateDraft(entry.entryId, (prev) => ({
                                    ...prev,
                                    clearTotp: e.target.checked,
                                    newTotpSecret: e.target.checked ? '' : prev.newTotpSecret,
                                  }))
                                }
                                className="accent-blue-700"
                              />
                              <span>Kompromittiertes 2FA-Secret entfernen (ich richte 2FA beim Dienst neu ein)</span>
                            </label>
                          </div>
                        )}

                        {/* 3. Shared Protected Custom Fields */}
                        {entry.sharedProtectedCustomFields.length > 0 && (
                          <div className="space-y-3 pt-3 border-t border-slate-200 dark:border-slate-800">
                            <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                              Geteilte geschützte Zusatzfelder ({entry.sharedProtectedCustomFields.length})
                            </div>
                            {entry.sharedProtectedCustomFields.map((cf) => {
                              const val = d.customFields[cf.key] || '';
                              return (
                                <div key={cf.key} className="space-y-1">
                                  <div className="flex items-center justify-between text-xs">
                                    <span className="font-mono text-slate-700 dark:text-slate-300">{cf.key}</span>
                                    <span
                                      className={`text-[11px] font-medium ${
                                        val.length > 0
                                          ? 'text-emerald-700 dark:text-emerald-400'
                                          : 'text-amber-700 dark:text-amber-400'
                                      }`}
                                    >
                                      {val.length > 0 ? 'Vorbereitet' : 'Änderung empfohlen'}
                                    </span>
                                  </div>
                                  <div className="flex items-center gap-2">
                                    <input
                                      type="text"
                                      value={val}
                                      onChange={(e) =>
                                        updateDraft(entry.entryId, (prev) => ({
                                          ...prev,
                                          customFields: {
                                            ...prev.customFields,
                                            [cf.key]: e.target.value,
                                          },
                                        }))
                                      }
                                      placeholder={`Neuer geschützter Wert für „${cf.key}“…`}
                                      className="flex-1 px-3 py-1.5 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                                    />
                                    {val && (
                                      <button
                                        type="button"
                                        onClick={() => void copyValue(`cf-${entry.entryId}-${cf.key}`, val)}
                                        className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-white border border-slate-200 dark:border-slate-700 rounded-md"
                                        aria-label="Wert kopieren"
                                      >
                                        {copiedKey === `cf-${entry.entryId}-${cf.key}` ? (
                                          <Check className="w-3.5 h-3.5 text-emerald-600" />
                                        ) : (
                                          <Copy className="w-3.5 h-3.5" />
                                        )}
                                      </button>
                                    )}
                                    <button
                                      type="button"
                                      onClick={() =>
                                        updateDraft(entry.entryId, (prev) => ({
                                          ...prev,
                                          customFields: {
                                            ...prev.customFields,
                                            [cf.key]: generateSecurePassword({
                                              length: 32,
                                              uppercase: true,
                                              lowercase: true,
                                              digits: true,
                                              symbols: false,
                                            }),
                                          },
                                        }))
                                      }
                                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-700 rounded-md whitespace-nowrap shrink-0"
                                    >
                                      <RefreshCw className="w-3 h-3" />
                                      <span>Generieren</span>
                                    </button>
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}

                        {/* 4. Shared SSH Key */}
                        {entry.hasSharedSshKey && (
                          <div className="space-y-2 pt-3 border-t border-slate-200 dark:border-slate-800">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                              <span className="inline-flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-200">
                                <Terminal className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                                <span>
                                  SSH-Schlüssel ({entry.sshAttachmentName || 'id_ed25519'})
                                </span>
                              </span>
                              <button
                                type="button"
                                disabled={generatingKey === `ssh:${entry.entryId}`}
                                onClick={() => void handleGenerateSshKey(entry)}
                                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-700 disabled:opacity-60 rounded-md whitespace-nowrap"
                              >
                                <RefreshCw
                                  className={`w-3 h-3 ${
                                    generatingKey === `ssh:${entry.entryId}` ? 'animate-spin' : ''
                                  }`}
                                />
                                <span>
                                  {d.newSshKey ? 'Erneut erzeugen' : 'Neues Ed25519-Paar erzeugen'}
                                </span>
                              </button>
                            </div>
                            {d.newSshKey && (
                              <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-emerald-200 dark:border-emerald-900 rounded-md space-y-1.5 text-xs">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-medium text-emerald-800 dark:text-emerald-300">
                                    Neuer öffentlicher Schlüssel (in authorized_keys hinterlegen):
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() => void copyValue(`ssh-pub-${entry.entryId}`, d.newSshKey!.publicKey)}
                                    className="inline-flex items-center gap-1 text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
                                  >
                                    {copiedKey === `ssh-pub-${entry.entryId}` ? (
                                      <Check className="w-3 h-3 text-emerald-600" />
                                    ) : (
                                      <Copy className="w-3 h-3" />
                                    )}
                                    <span>Public Key kopieren</span>
                                  </button>
                                </div>
                                <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all">
                                  {d.newSshKey.publicKey}
                                </div>
                                <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                  Fingerprint: {d.newSshKey.fingerprint}
                                </div>
                              </div>
                            )}
                          </div>
                        )}

                        {/* 5. Shared Passkey */}
                        {entry.hasSharedPasskey && (
                          <div className="space-y-2 pt-3 border-t border-slate-200 dark:border-slate-800">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                              <span className="inline-flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-200">
                                <Fingerprint className="w-3.5 h-3.5 text-indigo-700 dark:text-indigo-400" />
                                <span>
                                  Passkey ({entry.passkeyRelyingParty || 'WebAuthn'})
                                </span>
                              </span>
                              <button
                                type="button"
                                disabled={generatingKey === `pk:${entry.entryId}`}
                                onClick={() => void handleGeneratePasskey(entry)}
                                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-700 disabled:opacity-60 rounded-md whitespace-nowrap"
                              >
                                <RefreshCw
                                  className={`w-3 h-3 ${
                                    generatingKey === `pk:${entry.entryId}` ? 'animate-spin' : ''
                                  }`}
                                />
                                <span>{d.newPasskey ? 'Erneut erzeugen' : 'Neuen Passkey erzeugen'}</span>
                              </button>
                            </div>
                            {d.newPasskey && (
                              <div className="px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-emerald-200 dark:border-emerald-900 rounded-md text-[11px] font-mono text-emerald-800 dark:text-emerald-300 break-all">
                                Neuer Passkey vorbereitet · Credential-ID: {d.newPasskey.credentialId}
                              </div>
                            )}
                          </div>
                        )}

                        {/* 6. Shared Protected Attachments */}
                        {entry.sharedProtectedAttachments.length > 0 && (
                          <div className="space-y-2 pt-3 border-t border-slate-200 dark:border-slate-800">
                            <div className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-800 dark:text-slate-200">
                              <Paperclip className="w-3.5 h-3.5 text-slate-500" />
                              <span>
                                Geteilte geschützte Dateianhänge ({entry.sharedProtectedAttachments.length})
                              </span>
                            </div>
                            <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
                              {entry.sharedProtectedAttachments.map((att) => {
                                const ad = d.attachments[att.name] || { action: 'none' as const };
                                return (
                                  <div
                                    key={att.name}
                                    className="px-3 py-2.5 bg-slate-50 dark:bg-slate-950 flex flex-wrap items-center justify-between gap-2 text-xs"
                                  >
                                    <div className="min-w-0">
                                      <div className="font-mono text-slate-900 dark:text-slate-100 truncate">
                                        {att.name}
                                      </div>
                                      <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                                        {ad.action === 'replace'
                                          ? `Wird ersetzt durch ${ad.newName} (${formatBytes(ad.sizeBytes || 0)})`
                                          : ad.action === 'remove'
                                            ? 'Wird aus dem Eintrag entfernt'
                                            : `${formatBytes(att.sizeBytes)} · geschützt`}
                                      </div>
                                    </div>
                                    <div className="flex items-center gap-1.5 shrink-0">
                                      <label className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded cursor-pointer whitespace-nowrap">
                                        <Upload className="w-3 h-3" />
                                        <span>Ersetzen</span>
                                        <input
                                          type="file"
                                          className="hidden"
                                          onChange={(e) => {
                                            const f = e.target.files?.[0];
                                            if (f) void handleReplaceAttachmentFile(entry.entryId, att.name, f);
                                            e.target.value = '';
                                          }}
                                        />
                                      </label>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          updateDraft(entry.entryId, (prev) => ({
                                            ...prev,
                                            attachments: {
                                              ...prev.attachments,
                                              [att.name]:
                                                ad.action === 'remove'
                                                  ? { action: 'none' }
                                                  : { action: 'remove' },
                                            },
                                          }))
                                        }
                                        className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded border whitespace-nowrap ${
                                          ad.action === 'remove'
                                            ? 'text-red-800 dark:text-red-200 bg-red-100 dark:bg-red-950/60 border-red-300 dark:border-red-800'
                                            : 'text-red-700 dark:text-red-400 bg-white dark:bg-slate-900 border-red-200 dark:border-red-900 hover:bg-red-50 dark:hover:bg-red-950/30'
                                        }`}
                                      >
                                        <Trash2 className="w-3 h-3" />
                                        <span>{ad.action === 'remove' ? 'Entfernen aktiv' : 'Entfernen'}</span>
                                      </button>
                                    </div>
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </>
          ) : (
            /* EXPLICIT SKIP WARNING STEP */
            <div className="space-y-4">
              <div className="p-4 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md space-y-2.5">
                <div className="flex items-start gap-2.5">
                  <AlertTriangle className="w-5 h-5 text-red-700 dark:text-red-400 shrink-0 mt-0.5" />
                  <div className="space-y-1.5 text-xs">
                    <h3 className="text-sm font-semibold text-red-900 dark:text-red-200">
                      Achtung: Nicht geänderte Geheimnisse bleiben für den bisherigen Empfänger nutzbar
                    </h3>
                    <p className="text-red-800 dark:text-red-300 leading-relaxed">
                      Das Zurücknehmen der Freigabe entfernt lediglich die Nur-Lese-Anzeige im Webinterface.{' '}
                      <strong>
                        {share.targetType === 'group'
                          ? `Mitglieder der Gruppe „${share.targetName}“`
                          : share.targetName}
                      </strong>{' '}
                      konnten alle freigegebenen Daten bereits einsehen, kopieren oder manuell in eine eigene
                      KDBX4-Datenbank importieren
                      {share.totalImports > 0 ? ` (${share.totalImports}× dokumentierte Importe)` : ''}.
                    </p>
                    <p className="text-red-800 dark:text-red-300 leading-relaxed">
                      Solange Sie die unten aufgeführten geschützten Daten nicht sowohl beim jeweiligen Dienst als auch
                      in Ihrem Tresor ändern, bleibt ein unbefugter Zugriff weiterhin möglich.
                    </p>
                  </div>
                </div>
              </div>

              {stats.preparedCount > 0 && (
                <div className="p-3.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-2 text-xs">
                  <div className="font-medium text-slate-900 dark:text-slate-100">
                    Wie soll mit Ihren {stats.preparedCount} bereits vorbereiteten Änderungen verfahren werden?
                  </div>
                  <div className="space-y-1.5">
                    <label className="flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                      <input
                        type="radio"
                        name="skipModeChoice"
                        checked={skipModeChoice === 'save_partial'}
                        onChange={() => setSkipModeChoice('save_partial')}
                        className="accent-blue-700"
                      />
                      <span>
                        Bereits vorbereitete {stats.preparedCount} Änderungen im Tresor speichern und nur den Rest
                        überspringen
                      </span>
                    </label>
                    <label className="flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                      <input
                        type="radio"
                        name="skipModeChoice"
                        checked={skipModeChoice === 'skip_all'}
                        onChange={() => setSkipModeChoice('skip_all')}
                        className="accent-blue-700"
                      />
                      <span>Keine Änderungen am Tresor vornehmen und Freigabe direkt widerrufen</span>
                    </label>
                  </div>
                </div>
              )}

              <div className="space-y-2">
                <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                  Ungeänderte geteilte geschützte Elemente (
                  <span className="font-mono tabular-nums">
                    {skipModeChoice === 'save_partial' ? stats.missingLabels.length : stats.totalCount}
                  </span>
                  ):
                </div>
                <div className="max-h-48 overflow-y-auto border border-slate-200 dark:border-slate-800 rounded-md divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {(skipModeChoice === 'save_partial'
                    ? stats.missingLabels
                    : plan.entries.flatMap((e) => {
                        const list: Array<{ entryTitle: string; itemLabel: string }> = [];
                        if (e.hasSharedPassword) list.push({ entryTitle: e.title, itemLabel: 'Passwort' });
                        if (e.hasSharedTotp) list.push({ entryTitle: e.title, itemLabel: '2FA / TOTP-Secret' });
                        for (const cf of e.sharedProtectedCustomFields) {
                          list.push({ entryTitle: e.title, itemLabel: `Geschütztes Feld „${cf.key}“` });
                        }
                        if (e.hasSharedSshKey) {
                          list.push({
                            entryTitle: e.title,
                            itemLabel: `SSH-Schlüssel (${e.sshAttachmentName || 'id_ed25519'})`,
                          });
                        }
                        if (e.hasSharedPasskey) {
                          list.push({
                            entryTitle: e.title,
                            itemLabel: `Passkey (${e.passkeyRelyingParty || 'WebAuthn'})`,
                          });
                        }
                        for (const att of e.sharedProtectedAttachments) {
                          list.push({ entryTitle: e.title, itemLabel: `Geschützter Anhang „${att.name}“` });
                        }
                        return list;
                      })
                  ).map((item, idx) => (
                    <div
                      key={`${item.entryTitle}-${item.itemLabel}-${idx}`}
                      className="px-3 py-2 bg-white dark:bg-slate-900 flex items-center justify-between gap-3"
                    >
                      <span className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {item.entryTitle}
                      </span>
                      <span className="text-red-700 dark:text-red-400 shrink-0">{item.itemLabel}</span>
                    </div>
                  ))}
                </div>
              </div>

              <label className="flex items-start gap-2.5 p-3.5 bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md cursor-pointer text-xs text-slate-800 dark:text-slate-200">
                <input
                  type="checkbox"
                  checked={confirmSkipChecked}
                  onChange={(e) => setConfirmSkipChecked(e.target.checked)}
                  className="mt-0.5 accent-red-700"
                />
                <span>
                  Ich verstehe das Risiko: Die nicht geänderten geteilten Geheimnisse bleiben für den bisherigen
                  Empfänger nutzbar, bis ich sie eigenständig ändere. Freigabe dennoch widerrufen.
                </span>
              </label>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 flex flex-wrap items-center justify-between gap-3 shrink-0">
          {loading ? (
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
            >
              Abbrechen
            </button>
          ) : !plan || plan.totalProtectedItems === 0 ? (
            <>
              <button
                type="button"
                onClick={onClose}
                disabled={submitting}
                className="px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
              >
                Abbrechen
              </button>
              <button
                type="button"
                onClick={() => void handleSubmitDirectRevoke()}
                disabled={submitting}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-red-700 hover:bg-red-800 disabled:opacity-60 rounded-md whitespace-nowrap"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>{submitting ? 'Widerrufe…' : 'Freigabe widerrufen'}</span>
              </button>
            </>
          ) : step === 'rotate' ? (
            <>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onClose}
                  disabled={submitting}
                  className="px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap"
                >
                  Abbrechen
                </button>
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => {
                    setError(null);
                    setConfirmSkipChecked(false);
                    setSkipModeChoice(stats.preparedCount > 0 ? 'save_partial' : 'skip_all');
                    setStep('skip-warning');
                  }}
                  className="px-3 py-2 text-xs font-medium text-amber-800 dark:text-amber-300 hover:bg-amber-100/70 dark:hover:bg-amber-950/40 rounded-md whitespace-nowrap"
                >
                  {stats.preparedCount > 0 && !allPrepared
                    ? 'Rest überspringen…'
                    : 'Ohne Änderung überspringen…'}
                </button>
              </div>

              <button
                type="button"
                onClick={() => void handleSubmitFullRotate()}
                disabled={submitting || !allPrepared}
                title={
                  !allPrepared
                    ? 'Bitte bereiten Sie alle geteilten geschützten Elemente vor oder wählen Sie „Überspringen“.'
                    : undefined
                }
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap"
              >
                <Check className="w-3.5 h-3.5" />
                <span>
                  {submitting
                    ? 'Speichere & widerrufe…'
                    : `Alle ${stats.totalCount} Änderungen speichern & widerrufen`}
                </span>
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={() => {
                  setStep('rotate');
                  setError(null);
                }}
                disabled={submitting}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Zurück zur Änderung</span>
              </button>

              <button
                type="button"
                onClick={() => void handleConfirmSkipSubmit()}
                disabled={submitting || !confirmSkipChecked}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-red-700 hover:bg-red-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap"
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>
                  {submitting
                    ? 'Widerrufe…'
                    : skipModeChoice === 'save_partial' && stats.preparedCount > 0
                      ? `${stats.preparedCount} speichern & Rest überspringen`
                      : 'Trotzdem ohne Änderung widerrufen'}
                </span>
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
