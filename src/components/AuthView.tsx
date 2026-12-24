import React, { useEffect, useRef, useState } from 'react';
import { ArrowRight, Eye, EyeOff, KeyRound, Lock, ShieldCheck, Sun, Moon } from 'lucide-react';
import { api, setAuthToken } from '../api';
import type { AuthStatusResponse, PublicUser } from '../types';
import { OfflineBanner } from './OfflineBanner';
import { PWAInstallButton } from './PWAInstallButton';
import { SetupWizard } from './SetupWizard';

interface AuthViewProps {
  status: AuthStatusResponse;
  darkMode: boolean;
  initialError?: string | null;
  onClearInitialError?: () => void;
  onToggleDark: () => void;
  onAuthenticated: (user: PublicUser, notice?: string, passwordPolicyCompliant?: boolean) => void;
}

export function AuthView({
  status,
  darkMode,
  initialError,
  onClearInitialError,
  onToggleDark,
  onAuthenticated,
}: AuthViewProps) {
  // Login state
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [ssoPending, setSsoPending] = useState(false);
  const [error, setError] = useState<string | null>(initialError ?? null);
  const popupWatchRef = useRef<number | null>(null);

  useEffect(() => {
    if (initialError) {
      setError(initialError);
    }
  }, [initialError]);

  useEffect(() => {
    const handleOidcMessage = async (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const data = event.data as { type?: string; code?: string; error?: string } | null;
      if (!data || typeof data !== 'object') return;

      if (data.type === 'TRESOR_OIDC_SUCCESS' && typeof data.code === 'string' && data.code) {
        if (popupWatchRef.current !== null) {
          window.clearInterval(popupWatchRef.current);
          popupWatchRef.current = null;
        }
        setSsoPending(true);
        setError(null);
        try {
          const res = await api.exchangeOidcCode(data.code);
          setAuthToken(res.token);
          onAuthenticated(
            res.user,
            res.provisioned
              ? 'Neues SSO-Konto automatisch angelegt — persönliche KDBX4-Datei und automatisches Passwort wurden generiert.'
              : 'Erfolgreich per OpenID Connect angemeldet.'
          );
        } catch (err) {
          setError(err instanceof Error ? err.message : 'OIDC-Anmeldung fehlgeschlagen');
        } finally {
          setSsoPending(false);
        }
      } else if (data.type === 'TRESOR_OIDC_ERROR') {
        if (popupWatchRef.current !== null) {
          window.clearInterval(popupWatchRef.current);
          popupWatchRef.current = null;
        }
        setSsoPending(false);
        setError(typeof data.error === 'string' && data.error ? data.error : 'SSO-Anmeldung fehlgeschlagen');
      }
    };

    window.addEventListener('message', handleOidcMessage);
    return () => {
      window.removeEventListener('message', handleOidcMessage);
      if (popupWatchRef.current !== null) {
        window.clearInterval(popupWatchRef.current);
        popupWatchRef.current = null;
      }
    };
  }, [onAuthenticated]);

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
    onClearInitialError?.();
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

  const handleSsoStart = async () => {
    setError(null);
    onClearInitialError?.();
    setSsoPending(true);
    try {
      const { authorizationUrl } = await api.startOidcLogin();
      const parsedAuthUrl = new URL(authorizationUrl);
      const allowedScheme =
        parsedAuthUrl.protocol === 'https:' ||
        (parsedAuthUrl.protocol === 'http:' && window.location.protocol === 'http:');
      if (!allowedScheme) {
        throw new Error('Ungültige SSO-Zieladresse erhalten');
      }
      const isEmbedded = window.self !== window.top;

      if (isEmbedded) {
        const popup = window.open(
          authorizationUrl,
          'tresor_oidc_login',
          'width=540,height=720,menubar=no,toolbar=no,status=no'
        );
        if (!popup) {
          setSsoPending(false);
          setError('Das Anmeldefenster wurde vom Browser blockiert. Bitte erlauben Sie Popups für diese Seite.');
          return;
        }
        if (popupWatchRef.current !== null) {
          window.clearInterval(popupWatchRef.current);
        }
        popupWatchRef.current = window.setInterval(() => {
          if (popup.closed) {
            if (popupWatchRef.current !== null) {
              window.clearInterval(popupWatchRef.current);
              popupWatchRef.current = null;
            }
            setSsoPending(false);
          }
        }, 500);
      } else {
        window.location.assign(authorizationUrl);
      }
    } catch (err) {
      setSsoPending(false);
      setError(err instanceof Error ? err.message : 'OIDC-Weiterleitung konnte nicht gestartet werden');
    }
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
            <span>OpenID Connect SSO</span>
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
            <p className="text-xs font-medium text-blue-700 dark:text-blue-400">Zentraler Zugangsmanager</p>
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
                Hochwertiges Datenbankpasswort wird pro Konto automatisch erzeugt und ist im Webinterface
                für KeePass-Clients jederzeit abruf- und rotierbar.
              </p>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
                <ShieldCheck className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
                <span>WebDAV, Freigaben &amp; OpenID Connect</span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Granulare Nur-Lesen-Freigaben zwischen Benutzern und Gruppen. OpenID-Connect-Konten werden
                beim ersten Login automatisch bereitgestellt.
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
                  {status.sso.enabled
                    ? 'Melden Sie sich über Ihren OpenID-Connect-Anbieter oder lokal an.'
                    : 'Melden Sie sich mit Ihren Zugangsdaten an.'}
                </p>
              </div>

              {error && (
                <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                  {error}
                </div>
              )}

              {status.sso.enabled && (
                <div className="space-y-2">
                  <button
                    type="button"
                    disabled={ssoPending || submitting}
                    onClick={() => void handleSsoStart()}
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap"
                  >
                    <ShieldCheck className="w-4 h-4 shrink-0" />
                    <span>
                      {ssoPending
                        ? 'Weiterleitung zu SSO-Anbieter…'
                        : `Mit ${status.sso.providerName} anmelden`}
                    </span>
                  </button>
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
                        placeholder="admin"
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
                      disabled={submitting || ssoPending}
                      className={`w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap disabled:opacity-60 ${
                        status.sso.enabled
                          ? 'text-slate-900 dark:text-slate-100 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700'
                          : 'text-white bg-blue-700 hover:bg-blue-800'
                      }`}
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
