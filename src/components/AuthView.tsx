import React, { useState } from 'react';
import { ArrowRight, Eye, EyeOff, KeyRound, Lock, ShieldCheck, Sun, Moon } from 'lucide-react';
import { api, setAuthToken } from '../api';
import type { AuthStatusResponse, PublicUser } from '../types';
import { OfflineBanner } from './OfflineBanner';
import { PWAInstallButton } from './PWAInstallButton';
import { SetupWizard } from './SetupWizard';

interface AuthViewProps {
  status: AuthStatusResponse;
  darkMode: boolean;
  onToggleDark: () => void;
  onAuthenticated: (user: PublicUser, notice?: string, passwordPolicyCompliant?: boolean) => void;
}

const SSO_PRESET_GROUPS = [
  { value: 'tresor-infra', label: 'Infrastruktur (tresor-infra)' },
  { value: 'tresor-dev', label: 'Entwicklung (tresor-dev)' },
  { value: 'tresor-finance', label: 'Finanzen (tresor-finance)' },
  { value: 'tresor-admins', label: 'Administratoren (tresor-admins)' },
];

export function AuthView({ status, darkMode, onToggleDark, onAuthenticated }: AuthViewProps) {
  // Login state
  const [identifier, setIdentifier] = useState('admin');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  // SSO IdP simulator state
  const [ssoDrawerOpen, setSsoDrawerOpen] = useState(false);
  const [ssoEmail, setSsoEmail] = useState('lena.bergmann@unternehmen.de');
  const [ssoDisplayName, setSsoDisplayName] = useState('Lena Bergmann');
  const [ssoGroups, setSsoGroups] = useState<string[]>(['tresor-dev', 'tresor-infra']);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (status.needsBootstrap) {
    return (
      <SetupWizard
        status={status}
        darkMode={darkMode}
        onToggleDark={onToggleDark}
        onCompleted={onAuthenticated}
      />
    );
  }

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.login(identifier, password);
      setAuthToken(res.token);
      onAuthenticated(res.user, undefined, res.passwordPolicyCompliant);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Anmeldung fehlgeschlagen');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSsoSimulate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.simulateSsoLogin({
        email: ssoEmail,
        displayName: ssoDisplayName,
        groups: ssoGroups,
      });
      setAuthToken(res.token);
      onAuthenticated(
        res.user,
        res.provisioned
          ? 'Neues SSO-Konto automatisch angelegt — persönliche KDBX4-Datei und 32-Zeichen-Passwort wurden generiert.'
          : 'Erfolgreich per Single Sign-On angemeldet.'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SSO-Anmeldung fehlgeschlagen');
    } finally {
      setSubmitting(false);
    }
  };

  const toggleSsoGroup = (val: string) => {
    setSsoGroups((prev) => (prev.includes(val) ? prev.filter((g) => g !== val) : [...prev, val]));
  };

  return (
    <div className="min-h-dvh bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col pb-safe pl-safe pr-safe">
      <header className="border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 pt-safe">
        <div className="h-14 px-4 sm:px-6 flex items-center justify-between gap-6">
          <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
            <Lock className="w-4 h-4 text-blue-700 dark:text-blue-400" aria-hidden="true" />
            <span className="font-display text-base font-semibold tracking-tight">TresorRS</span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 hidden sm:flex items-center gap-2 whitespace-nowrap">
            <span>KDBX4-Tresor</span>
            <span aria-hidden="true">·</span>
            <span>WebDAV für KeePass</span>
            <span aria-hidden="true">·</span>
            <span>OIDC & SAML SSO</span>
          </div>
          <button
            type="button"
            onClick={onToggleDark}
            className="inline-flex items-center gap-2 px-3 py-2 sm:py-1.5 min-h-[40px] sm:min-h-0 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            aria-label={darkMode ? 'Helles Design aktivieren' : 'Dunkles Design aktivieren'}
          >
            {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            <span>{darkMode ? 'Hell' : 'Dunkel'}</span>
          </button>
        </div>
      </header>

      <OfflineBanner />

      <main className="flex-1 grid lg:grid-cols-12 max-w-6xl w-full mx-auto px-4 sm:px-6 py-8 sm:py-12 gap-8 sm:gap-12 items-center">
        {/* Left: Architecture & Value Summary */}
        <section className="lg:col-span-6 space-y-6">
          <div className="space-y-3">
            <p className="text-xs font-medium text-blue-700 dark:text-blue-400">
              {status.needsBootstrap ? 'Erstkonfiguration' : 'Zentraler Zugangsmanager'}
            </p>
            <h1 className="font-display text-3xl sm:text-4xl font-semibold tracking-tight text-slate-900 dark:text-white [text-wrap:balance]">
              Persönliche KDBX4-Tresore mit direkter WebDAV-Freigabe
            </h1>
            <p className="text-sm sm:text-base text-slate-600 dark:text-slate-400 leading-relaxed max-w-xl">
              Jeder Benutzer erhält eine eigene, mit Argon2id verschlüsselte KeePass-KDBX4-Datei samt
              automatisch generiertem Datenbankpasswort. Über das Webinterface und per WebDAV lassen sich
              KeePassXC, KeePassDX und Strongbox nahtlos anbinden.
            </p>
          </div>

          <div className="border-t border-slate-200 dark:border-slate-800 pt-6 grid sm:grid-cols-2 gap-6">
            <div className="space-y-1.5">
              <div className="flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
                <KeyRound className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
                <span>Automatisches KDBX4-Passwort</span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Hochwertiges 32-Zeichen-Passwort wird pro Konto automatisch erzeugt und ist im Webinterface
                für KeePass-Clients jederzeit abruf- und rotierbar.
              </p>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
                <ShieldCheck className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
                <span>WebDAV, Gruppen & SSO</span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Geteilte Gruppen-Einträge werden direkt in die Benutzer-Tresore synchronisiert.
                OIDC- und SAML-Konten werden beim ersten Login automatisch bereitgestellt.
              </p>
            </div>
          </div>
        </section>

        {/* Right: Single-Elevation Auth Surface */}
        <section className="lg:col-span-6">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 sm:p-8">
            <div className="space-y-6">
                <div className="space-y-1">
                  <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                    Am Tresor anmelden
                  </h2>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Melden Sie sich lokal oder über den konfigurierten Single-Sign-On-Anbieter an.
                  </p>
                </div>

                {error && (
                  <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                    {error}
                  </div>
                )}

                {status.sso.enabled && (
                  <div className="space-y-3">
                    <button
                      type="button"
                      onClick={() => {
                        setError(null);
                        setSsoDrawerOpen((v) => !v);
                      }}
                      className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-900 dark:text-slate-100 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-md transition-colors whitespace-nowrap"
                    >
                      <ShieldCheck className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                      <span>Mit {status.sso.providerName} anmelden</span>
                    </button>

                    {ssoDrawerOpen && (
                      <form
                        onSubmit={handleSsoSimulate}
                        className="p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-3"
                      >
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                            OIDC Identity Provider (Test-Login & JIT-Provisionierung)
                          </span>
                          <button
                            type="button"
                            onClick={() => {
                              setSsoEmail('clara.neumann@unternehmen.de');
                              setSsoDisplayName('Clara Neumann');
                              setSsoGroups(['tresor-dev']);
                            }}
                            className="text-xs text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                          >
                            Neuen Benutzer testen
                          </button>
                        </div>

                        <div className="grid sm:grid-cols-2 gap-3">
                          <label className="block space-y-1">
                            <span className="text-xs text-slate-600 dark:text-slate-400">SSO E-Mail</span>
                            <input
                              type="email"
                              required
                              value={ssoEmail}
                              onChange={(e) => setSsoEmail(e.target.value)}
                              className="w-full px-2.5 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                            />
                          </label>
                          <label className="block space-y-1">
                            <span className="text-xs text-slate-600 dark:text-slate-400">Name</span>
                            <input
                              type="text"
                              required
                              value={ssoDisplayName}
                              onChange={(e) => setSsoDisplayName(e.target.value)}
                              className="w-full px-2.5 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                            />
                          </label>
                        </div>

                        <div className="space-y-1.5">
                          <span className="text-xs text-slate-600 dark:text-slate-400">
                            Übermittelte OIDC Gruppen-Claims
                          </span>
                          <div className="grid sm:grid-cols-2 gap-1.5">
                            {SSO_PRESET_GROUPS.map((grp) => (
                              <label
                                key={grp.value}
                                className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer"
                              >
                                <input
                                  type="checkbox"
                                  checked={ssoGroups.includes(grp.value)}
                                  onChange={() => toggleSsoGroup(grp.value)}
                                  className="rounded border-slate-300 dark:border-slate-600 text-blue-700"
                                />
                                <span className="truncate">{grp.label}</span>
                              </label>
                            ))}
                          </div>
                        </div>

                        <button
                          type="submit"
                          disabled={submitting}
                          className="w-full px-3 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap"
                        >
                          {submitting ? 'SSO-Token wird geprüft…' : 'OIDC-Anmeldung ausführen'}
                        </button>
                      </form>
                    )}
                  </div>
                )}

                {status.sso.allowLocalFallback && (
                  <>
                    {status.sso.enabled && (
                      <div className="relative flex items-center py-1">
                        <div className="flex-grow border-t border-slate-200 dark:border-slate-800" />
                        <span className="px-3 text-xs text-slate-500 dark:text-slate-400">oder lokal</span>
                        <div className="flex-grow border-t border-slate-200 dark:border-slate-800" />
                      </div>
                    )}

                    <form onSubmit={handleLogin} className="space-y-4">
                      <label className="block space-y-1.5">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Benutzername oder E-Mail
                        </span>
                        <input
                          type="text"
                          required
                          value={identifier}
                          onChange={(e) => setIdentifier(e.target.value)}
                          autoComplete="username"
                          className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        />
                      </label>

                      <label className="block space-y-1.5">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Passwort</span>
                        <div className="relative">
                          <input
                            type={showPassword ? 'text' : 'password'}
                            required
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            autoComplete="current-password"
                            className="w-full pl-3 pr-10 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                          />
                          <button
                            type="button"
                            onClick={() => setShowPassword((v) => !v)}
                            className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-500 hover:text-slate-700 dark:hover:text-slate-300"
                            aria-label={showPassword ? 'Passwort verbergen' : 'Passwort anzeigen'}
                          >
                            {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                          </button>
                        </div>
                      </label>

                      <button
                        type="submit"
                        disabled={submitting}
                        className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap"
                      >
                        <span>{submitting ? 'Anmeldung läuft…' : 'Anmelden'}</span>
                        <ArrowRight className="w-4 h-4" />
                      </button>
                    </form>
                  </>
                )}

                <div className="pt-2 flex justify-center sm:justify-start">
                  <PWAInstallButton variant="compact" />
                </div>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
