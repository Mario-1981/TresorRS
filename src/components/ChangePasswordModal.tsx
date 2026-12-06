import React, { useState } from 'react';
import { Eye, EyeOff, KeyRound, RefreshCw, X } from 'lucide-react';
import { api } from '../api';
import type { PublicUser } from '../types';
import { evaluateLoginPasswordPolicy, generateSecurePassword } from '../utils/password';
import { PasswordPolicyChecklist } from './PasswordPolicyChecklist';

interface ChangePasswordModalProps {
  /** If provided, admin resets this user's password via PATCH /api/users/:id. Otherwise current user changes own password. */
  targetUser?: PublicUser | null;
  onClose: () => void;
  onSaved: (message: string) => void;
}

export function ChangePasswordModal({ targetUser = null, onClose, onSaved }: ChangePasswordModalProps) {
  const isAdminReset = Boolean(targetUser);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPasswords, setShowPasswords] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const policyEval = evaluateLoginPasswordPolicy(newPassword);

  const handleGenerate = () => {
    const generated = generateSecurePassword({
      length: 18,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
    });
    setNewPassword(generated);
    setConfirmPassword(generated);
    setShowPasswords(true);
    setError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!isAdminReset && !currentPassword) {
      setError('Bitte geben Sie Ihr aktuelles Anmeldepasswort ein.');
      return;
    }
    if (!policyEval.valid) {
      setError(policyEval.errorMessage || 'Das neue Passwort erfüllt nicht die Passwortrichtlinie.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Die beiden neuen Passwörter stimmen nicht überein.');
      return;
    }

    setSaving(true);
    try {
      if (targetUser) {
        await api.updateUser(targetUser.id, { password: newPassword });
        onSaved(`Anmeldepasswort für „${targetUser.displayName}“ (${targetUser.username}) wurde aktualisiert.`);
      } else {
        await api.changePassword(currentPassword, newPassword);
        onSaved('Ihr Web-Anmeldepasswort wurde gemäß Passwortrichtlinie aktualisiert.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passwort konnte nicht geändert werden');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="change-pw-title"
    >
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg max-w-md w-full overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2 min-w-0">
            <KeyRound className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
            <h3
              id="change-pw-title"
              className="font-display text-base font-semibold text-slate-900 dark:text-white truncate"
            >
              {targetUser
                ? `Passwort ändern: ${targetUser.username}`
                : 'Anmeldepasswort ändern'}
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

        <form onSubmit={(e) => void handleSubmit(e)} className="p-6 space-y-4">
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            {targetUser
              ? `Legen Sie ein neues Web-Anmeldepasswort für ${targetUser.displayName} fest. Das separate KDBX4-Datenbankpasswort bleibt davon unberührt.`
              : 'Ändern Sie hier Ihr lokales Web-Anmeldepasswort. Ihr separates KDBX4-Datenbankpasswort für KeePass-Clients bleibt unverändert.'}
          </p>

          {error && (
            <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
              {error}
            </div>
          )}

          {!isAdminReset && (
            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Aktuelles Anmeldepasswort
              </span>
              <input
                type={showPasswords ? 'text' : 'password'}
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                autoComplete="current-password"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
              />
            </label>
          )}

          <div className="space-y-1.5">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Neues Anmeldepasswort
            </span>
            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <input
                  type={showPasswords ? 'text' : 'password'}
                  required
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                  placeholder="Mind. 8 Zeichen, 3 von 4 Zeichenarten"
                  className="w-full pl-3 pr-10 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                />
                <button
                  type="button"
                  onClick={() => setShowPasswords((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-500 hover:text-slate-700 dark:hover:text-slate-300"
                  aria-label={showPasswords ? 'Passwort verbergen' : 'Passwort anzeigen'}
                >
                  {showPasswords ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <button
                type="button"
                onClick={handleGenerate}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-md whitespace-nowrap shrink-0"
                title="Richtlinienkonformes Passwort generieren"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Generieren</span>
              </button>
            </div>
          </div>

          <PasswordPolicyChecklist password={newPassword} />

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Neues Passwort bestätigen
            </span>
            <input
              type={showPasswords ? 'text' : 'password'}
              required
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              autoComplete="new-password"
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
            />
          </label>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
            >
              Abbrechen
            </button>
            <button
              type="submit"
              disabled={saving || !policyEval.valid || newPassword !== confirmPassword}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md whitespace-nowrap"
            >
              {saving ? 'Speichert…' : 'Passwort speichern'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
