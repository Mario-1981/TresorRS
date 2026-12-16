import React, { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  FolderSync,
  Lock,
  RefreshCw,
  Save,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { api } from '../api';
import type {
  OidcClientSecretSource,
  OidcDiscoveryTestResult,
  PublicUser,
  SsoConfig,
  VaultPolicyConfig,
} from '../types';
import { formatDateTime } from '../utils/password';

interface SsoArchitectureViewProps {
  currentUser: PublicUser;
}

type SubTab = 'sso' | 'policy';

export function SsoArchitectureView({ currentUser }: SsoArchitectureViewProps) {
  const isAdmin = currentUser.role === 'admin';
  const [tab, setTab] = useState<SubTab>('sso');

  // SSO Config state
  const [config, setConfig] = useState<SsoConfig | null>(null);
  const [secretConfigured, setSecretConfigured] = useState(false);
  const [secretSource, setSecretSource] = useState<OidcClientSecretSource>('none');
  const [secretStoredInDb, setSecretStoredInDb] = useState(false);
  const [secretDecryptable, setSecretDecryptable] = useState(true);
  const [persistenceConfigured, setPersistenceConfigured] = useState(true);
  const [secretInput, setSecretInput] = useState('');
  const [showSecretInput, setShowSecretInput] = useState(false);
  const [clearingSecret, setClearingSecret] = useState(false);
  const [redirectUri, setRedirectUri] = useState('');
  const [saving, setSaving] = useState(false);
  const [testingDiscovery, setTestingDiscovery] = useState(false);
  const [discoveryResult, setDiscoveryResult] = useState<OidcDiscoveryTestResult | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Vault & WebDAV Policy state
  const [policy, setPolicy] = useState<VaultPolicyConfig | null>(null);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    if (!isAdmin) return;
    const load = async () => {
      try {
        const [ssoRes, policyRes] = await Promise.all([api.getSsoConfig(), api.getPolicy()]);
        setConfig(ssoRes.config);
        setSecretConfigured(ssoRes.oidcClientSecretConfigured);
        setSecretSource(ssoRes.oidcClientSecretSource);
        setSecretStoredInDb(ssoRes.oidcClientSecretStoredInDb);
        setSecretDecryptable(ssoRes.oidcClientSecretDecryptable);
        setPersistenceConfigured(ssoRes.persistenceConfigured);
        setRedirectUri(ssoRes.redirectUri);
        setPolicy(policyRes.policy);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Konfiguration konnte nicht geladen werden');
      }
    };
    void load();
  }, [isAdmin]);

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policy) return;
    setSavingPolicy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.updatePolicy(policy);
      setPolicy(res.policy);
      setNotice('KDBX4- und WebDAV-Richtlinien gespeichert.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Speichern fehlgeschlagen');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleSaveSso = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!config) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const trimmedSecret = secretInput.trim();
      const res = await api.updateSsoConfig({
        ...config,
        protocol: 'oidc',
        ...(trimmedSecret ? { oidcClientSecret: trimmedSecret } : {}),
      });
      setConfig(res.config);
      setSecretConfigured(res.oidcClientSecretConfigured);
      setSecretSource(res.oidcClientSecretSource);
      setSecretStoredInDb(res.oidcClientSecretStoredInDb);
      setSecretDecryptable(res.oidcClientSecretDecryptable);
      setPersistenceConfigured(res.persistenceConfigured);
      setSecretInput('');
      setShowSecretInput(false);
      setNotice(
        trimmedSecret
          ? 'OpenID-Connect-Konfiguration gespeichert und Client Secret mit AES-256-GCM verschlüsselt abgelegt.'
          : 'OpenID-Connect-Konfiguration gespeichert.'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Speichern fehlgeschlagen');
    } finally {
      setSaving(false);
    }
  };

  const handleTestDiscovery = async () => {
    if (!config?.issuerUrl.trim()) {
      setError('Bitte geben Sie zuerst eine gültige Issuer / Discovery URL ein.');
      return;
    }
    setTestingDiscovery(true);
    setError(null);
    setNotice(null);
    setDiscoveryResult(null);
    try {
      const res = await api.testOidcDiscovery(config.issuerUrl.trim());
      setDiscoveryResult(res);
      setNotice('OIDC-Discovery erfolgreich erreicht und validiert.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'OIDC-Discovery-Prüfung fehlgeschlagen');
    } finally {
      setTestingDiscovery(false);
    }
  };

  const handleClearStoredSecret = async () => {
    setClearingSecret(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.updateSsoConfig({ clearOidcClientSecret: true });
      setConfig(res.config);
      setSecretConfigured(res.oidcClientSecretConfigured);
      setSecretSource(res.oidcClientSecretSource);
      setSecretStoredInDb(res.oidcClientSecretStoredInDb);
      setSecretDecryptable(res.oidcClientSecretDecryptable);
      setPersistenceConfigured(res.persistenceConfigured);
      setSecretInput('');
      setNotice('Gespeichertes OIDC Client Secret wurde aus der Datenbank entfernt.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Entfernen fehlgeschlagen');
    } finally {
      setClearingSecret(false);
    }
  };

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      setError('Kopieren fehlgeschlagen');
    }
  };

  if (!isAdmin) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 text-xs text-slate-600 dark:text-slate-400">
        Für die Verwaltung von SSO und KDBX4-/WebDAV-Richtlinien sind Administratorrechte erforderlich.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3 text-xs text-emerald-800 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md">
          {notice}
        </div>
      )}

      <div className="inline-flex items-center p-1 bg-slate-200/70 dark:bg-slate-800 rounded-md">
        <button
          type="button"
          onClick={() => setTab('sso')}
          className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
            tab === 'sso'
              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          OpenID Connect (SSO)
        </button>
        <button
          type="button"
          onClick={() => setTab('policy')}
          className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
            tab === 'policy'
              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          KDBX4 &amp; WebDAV-Richtlinien
        </button>
      </div>

      {/* KDBX4 & WEBDAV POLICY TAB */}
      {tab === 'policy' && isAdmin && policy && (
        <form
          onSubmit={handleSavePolicy}
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-6"
        >
          <div className="space-y-1 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-2">
              <FolderSync className="w-4 h-4 text-blue-700 dark:text-blue-400" />
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Globale KDBX4- &amp; WebDAV-Richtlinien
              </h2>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Gilt für neu angelegte Benutzer-Tresore, KDBX4-Passwortrotationen und alle WebDAV-Anbindungen.
            </p>
          </div>

          <div className="grid sm:grid-cols-3 gap-4">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Argon2id-Profil</span>
              <select
                value={policy.kdfProfile}
                onChange={(e) =>
                  setPolicy({ ...policy, kdfProfile: e.target.value as VaultPolicyConfig['kdfProfile'] })
                }
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              >
                <option value="standard">Web-optimiert (16 MiB · 2 Iter.)</option>
                <option value="balanced">Ausgewogen (32 MiB · 2 Iter.)</option>
                <option value="high">Hochsicherheit (64 MiB · 3 Iter.)</option>
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">KDBX4-Chiffre</span>
              <select
                value={policy.cipher}
                onChange={(e) => setPolicy({ ...policy, cipher: e.target.value as VaultPolicyConfig['cipher'] })}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              >
                <option value="aes256">AES-256-CBC</option>
                <option value="chacha20">ChaCha20</option>
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Auto-KDBX4-Passwortlänge
              </span>
              <select
                value={policy.autoPasswordLength}
                onChange={(e) =>
                  setPolicy({
                    ...policy,
                    autoPasswordLength: Number(e.target.value) as VaultPolicyConfig['autoPasswordLength'],
                  })
                }
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              >
                <option value={24}>24 Zeichen</option>
                <option value={32}>32 Zeichen</option>
                <option value={40}>40 Zeichen</option>
              </select>
            </label>
          </div>

          <div className="space-y-4 pt-2 border-t border-slate-200 dark:border-slate-800">
            <div className="grid sm:grid-cols-2 gap-4 items-start pt-2">
              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Web-Sitzungsdauer (Inaktivitäts-Timeout)
                </span>
                <select
                  value={policy.sessionTimeoutMinutes ?? 480}
                  onChange={(e) =>
                    setPolicy({
                      ...policy,
                      sessionTimeoutMinutes: Number(e.target.value),
                    })
                  }
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                >
                  <option value={60}>60 Minuten</option>
                  <option value={120}>2 Stunden</option>
                  <option value={240}>4 Stunden</option>
                  <option value={480}>8 Stunden (Standard)</option>
                  <option value={1440}>24 Stunden</option>
                  <option value={10080}>7 Tage</option>
                  <option value={43200}>30 Tage</option>
                </select>
                <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                  Gilt für SSO- und lokale Web-Anmeldungen und bleibt auch nach Seiten-Reloads sowie Server-Neustarts erhalten.
                </span>
              </label>

              <div className="space-y-3 sm:pt-5">
                <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={policy.slidingSessionRenewal !== false}
                    onChange={(e) => setPolicy({ ...policy, slidingSessionRenewal: e.target.checked })}
                    className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-blue-700"
                  />
                  <span>
                    <span className="font-medium text-slate-800 dark:text-slate-200">
                      Sitzung bei Aktivität automatisch verlängern
                    </span>
                    <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                      Solange TresorRS genutzt wird, läuft die Sitzung nicht ab (Sliding Session).
                    </span>
                  </span>
                </label>
              </div>
            </div>

            <div className="space-y-3 pt-2 border-t border-slate-200 dark:border-slate-800">
              <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policy.webdavEnabled}
                  onChange={(e) => setPolicy({ ...policy, webdavEnabled: e.target.checked })}
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-blue-700"
                />
                <span>WebDAV-Freigabe für KeePass-Clients aktivieren</span>
              </label>
              <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  disabled={!policy.webdavEnabled}
                  checked={policy.webdavRequireAppToken}
                  onChange={(e) => setPolicy({ ...policy, webdavRequireAppToken: e.target.checked })}
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-blue-700 disabled:opacity-50"
                />
                <span>Für WebDAV ausschließlich dedizierte App-Tokens erlauben (strikter Modus)</span>
              </label>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex justify-end">
            <button
              type="submit"
              disabled={savingPolicy}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md whitespace-nowrap"
            >
              <Save className="w-3.5 h-3.5" />
              <span>{savingPolicy ? 'Speichert…' : 'Richtlinien speichern'}</span>
            </button>
          </div>
        </form>
      )}

      {/* OIDC SSO CONFIG */}
      {tab === 'sso' && isAdmin && config && (
        <form
          onSubmit={handleSaveSso}
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-6"
        >
          <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                  OpenID Connect (OIDC / OAuth 2.0 + PKCE S256)
                </h2>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Verbinden Sie Keycloak, Authentik, Authelia, Pocket ID, Microsoft Entra ID oder Okta per echtem
                Authorization-Code-Flow mit PKCE und JWKS-Signaturprüfung (RS/PS/ES, EdDSA sowie quantensicheres{' '}
                <span className="font-mono text-slate-700 dark:text-slate-300">ML-DSA-65</span> &amp;{' '}
                <span className="font-mono text-slate-700 dark:text-slate-300">ML-DSA-87</span> nach FIPS 204 / RFC 9964).
              </p>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              Aktualisiert: {formatDateTime(config.updatedAt)}
            </span>
          </div>

          <div className="grid sm:grid-cols-2 gap-4">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Anbieter-Bezeichnung</span>
              <input
                type="text"
                value={config.providerName}
                onChange={(e) => setConfig({ ...config, providerName: e.target.value })}
                placeholder="z. B. Keycloak SSO"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Client ID</span>
              <input
                type="text"
                value={config.clientId}
                onChange={(e) => setConfig({ ...config, clientId: e.target.value })}
                placeholder="z. B. tresor-rs"
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>

            <div className="sm:col-span-2 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="sso-issuer-url"
                  className="text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Issuer / Discovery URL (HTTPS)
                </label>
                <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                  /.well-known/openid-configuration wird automatisch ergänzt
                </span>
              </div>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  id="sso-issuer-url"
                  type="url"
                  value={config.issuerUrl}
                  onChange={(e) => {
                    setConfig({ ...config, issuerUrl: e.target.value });
                    setDiscoveryResult(null);
                  }}
                  placeholder="https://auth.ihre-domain.de/realms/tresor"
                  className="flex-1 px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                />
                <button
                  type="button"
                  onClick={() => void handleTestDiscovery()}
                  disabled={testingDiscovery || !config.issuerUrl.trim()}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${testingDiscovery ? 'animate-spin' : ''}`} />
                  <span>{testingDiscovery ? 'Prüft…' : 'Discovery prüfen'}</span>
                </button>
              </div>
            </div>

            {discoveryResult && (
              <div className="sm:col-span-2 p-4 bg-slate-50 dark:bg-slate-950 border border-emerald-200 dark:border-emerald-900 rounded-md space-y-2 text-xs">
                <div className="flex items-center gap-2 font-medium text-emerald-700 dark:text-emerald-400">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>OIDC-Endpunkte erfolgreich ermittelt</span>
                </div>
                <dl className="grid sm:grid-cols-2 gap-x-4 gap-y-1.5 font-mono text-[11px]">
                  <div className="min-w-0">
                    <dt className="text-slate-500 dark:text-slate-400">Issuer</dt>
                    <dd className="text-slate-900 dark:text-slate-100 truncate" title={discoveryResult.issuer}>
                      {discoveryResult.issuer}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-slate-500 dark:text-slate-400">PKCE S256</dt>
                    <dd className="text-slate-900 dark:text-slate-100">
                      {discoveryResult.pkceS256Supported ? 'Unterstützt' : 'Nicht explizit gelistet'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-slate-500 dark:text-slate-400">Authorization Endpoint</dt>
                    <dd
                      className="text-slate-900 dark:text-slate-100 truncate"
                      title={discoveryResult.authorizationEndpoint}
                    >
                      {discoveryResult.authorizationEndpoint}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-slate-500 dark:text-slate-400">Token Endpoint</dt>
                    <dd className="text-slate-900 dark:text-slate-100 truncate" title={discoveryResult.tokenEndpoint}>
                      {discoveryResult.tokenEndpoint}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-slate-500 dark:text-slate-400">JWKS URI</dt>
                    <dd className="text-slate-900 dark:text-slate-100 truncate" title={discoveryResult.jwksUri}>
                      {discoveryResult.jwksUri}
                    </dd>
                  </div>
                  {discoveryResult.userinfoEndpoint && (
                    <div className="min-w-0">
                      <dt className="text-slate-500 dark:text-slate-400">UserInfo Endpoint</dt>
                      <dd
                        className="text-slate-900 dark:text-slate-100 truncate"
                        title={discoveryResult.userinfoEndpoint}
                      >
                        {discoveryResult.userinfoEndpoint}
                      </dd>
                    </div>
                  )}
                  {discoveryResult.signingAlgs.length > 0 && (
                    <div className="sm:col-span-2 min-w-0">
                      <dt className="text-slate-500 dark:text-slate-400">Signaturalgorithmen (ID-Token)</dt>
                      <dd className="text-slate-900 dark:text-slate-100 break-words">
                        {discoveryResult.signingAlgs.join(', ')}
                        {discoveryResult.postQuantumSigningAlgs &&
                          discoveryResult.postQuantumSigningAlgs.length > 0 && (
                            <span className="ml-2 font-sans font-medium text-emerald-700 dark:text-emerald-400">
                              · Quantensicher kompatibel ({discoveryResult.postQuantumSigningAlgs.join(', ')})
                            </span>
                          )}
                      </dd>
                    </div>
                  )}
                </dl>
              </div>
            )}

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">OIDC Scopes</span>
              <input
                type="text"
                value={config.scopes}
                onChange={(e) => setConfig({ ...config, scopes: e.target.value })}
                placeholder="openid profile email groups"
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Gruppen-Claim (auch verschachtelt, z. B. <code className="font-mono">realm_access.roles</code>)
              </span>
              <input
                type="text"
                value={config.groupClaim}
                onChange={(e) => setConfig({ ...config, groupClaim: e.target.value })}
                placeholder="groups"
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>

            <label className="block space-y-1 sm:col-span-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Administrator-Gruppenwert (optional)
              </span>
              <input
                type="text"
                value={config.adminGroupValue}
                onChange={(e) => setConfig({ ...config, adminGroupValue: e.target.value })}
                placeholder="tresor-admins"
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>
          </div>

          {/* Read-only callback URL & encrypted client secret */}
          <div className="grid sm:grid-cols-2 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
            <div className="space-y-1">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                OIDC Redirect URI (beim IdP eintragen)
              </span>
              <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                <code className="text-xs font-mono truncate">{redirectUri}</code>
                <button
                  type="button"
                  onClick={() => void copyText('cb-url', redirectUri)}
                  className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                  aria-label="OIDC Redirect URI kopieren"
                >
                  {copiedKey === 'cb-url' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Tragen Sie diese exakte URL als erlaubte Redirect-URI bei Ihrem OpenID-Connect-Anbieter ein.
              </p>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="sso-oidc-client-secret"
                  className="text-xs font-medium text-slate-600 dark:text-slate-400"
                >
                  Client Secret (<code className="font-mono">OIDC_CLIENT_SECRET</code>)
                </label>
                {secretStoredInDb && (
                  <button
                    type="button"
                    onClick={() => void handleClearStoredSecret()}
                    disabled={clearingSecret || saving}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-red-600 dark:text-red-400 hover:underline disabled:opacity-50 whitespace-nowrap"
                  >
                    <Trash2 className="w-3 h-3" />
                    <span>{clearingSecret ? 'Entfernt…' : 'Gespeichertes Secret löschen'}</span>
                  </button>
                )}
              </div>
              <div className="relative flex items-center">
                <input
                  id="sso-oidc-client-secret"
                  type={showSecretInput ? 'text' : 'password'}
                  value={secretInput}
                  onChange={(e) => setSecretInput(e.target.value)}
                  autoComplete="new-password"
                  maxLength={1024}
                  placeholder={
                    secretStoredInDb
                      ? '•••••••••••• (verschlüsselt hinterlegt — leer lassen zum Beibehalten)'
                      : 'Client Secret eingeben (bei Public-PKCE-Clients optional)'
                  }
                  className="w-full pr-9 pl-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                />
                <button
                  type="button"
                  onClick={() => setShowSecretInput((v) => !v)}
                  aria-label={showSecretInput ? 'Eingabe verbergen' : 'Eingabe anzeigen'}
                  className="absolute right-2 p-1 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white"
                >
                  {showSecretInput ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
              <div className="text-[11px] leading-relaxed">
                {secretSource === 'env' ? (
                  <span className="text-emerald-700 dark:text-emerald-400 font-medium inline-flex items-center gap-1">
                    <Lock className="w-3 h-3 shrink-0" />
                    <span>
                      Aktiv über Server-Umgebungsvariable <code className="font-mono">OIDC_CLIENT_SECRET</code> (hat
                      Vorrang{secretStoredInDb ? '; DB-Wert zusätzlich verschlüsselt vorhanden' : ''})
                    </span>
                  </span>
                ) : secretSource === 'database' ? (
                  <span className="text-emerald-700 dark:text-emerald-400 font-medium inline-flex items-center gap-1">
                    <Lock className="w-3 h-3 shrink-0" />
                    <span>Verschlüsselt in der Datenbank gespeichert (AES-256-GCM · wird nie im Klartext angezeigt)</span>
                  </span>
                ) : secretStoredInDb && !secretDecryptable ? (
                  <span className="text-amber-700 dark:text-amber-400 font-medium">
                    Gespeichertes Secret konnte mit dem aktuellen Schlüssel nicht entschlüsselt werden — bitte neu
                    speichern und <code className="font-mono">VAULT_ENCRYPTION_KEY</code> dauerhaft setzen.
                  </span>
                ) : secretConfigured ? (
                  <span className="text-emerald-700 dark:text-emerald-400 font-medium">Konfiguriert</span>
                ) : (
                  <span className="text-slate-500 dark:text-slate-400">
                    Optional für Public-PKCE-Clients; für Confidential Clients hier verschlüsselt speichern oder per{' '}
                    <code className="font-mono">OIDC_CLIENT_SECRET</code> übergeben.
                  </span>
                )}
              </div>
              {!persistenceConfigured && (
                <p className="text-[11px] text-amber-700 dark:text-amber-400">
                  Hinweis: Setzen Sie <code className="font-mono">VAULT_ENCRYPTION_KEY</code> in der Server-Umgebung,
                  damit verschlüsselte Secrets einen Container-Neustart überdauern.
                </p>
              )}
            </div>
          </div>

          <div className="grid sm:grid-cols-2 gap-3 pt-2">
            {(
              [
                ['enabled', 'OpenID Connect (SSO) auf der Anmeldeseite aktivieren'],
                ['autoProvisionUsers', 'Neue Benutzer & KDBX4 beim ersten SSO-Login automatisch anlegen'],
                ['allowLocalFallback', 'Lokale Passwort-Anmeldung als Fallback erlauben'],
              ] as const
            ).map(([field, label]) => (
              <label key={field} className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={config[field]}
                  onChange={(e) => setConfig({ ...config, [field]: e.target.checked })}
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-blue-700"
                />
                <span>{label}</span>
              </label>
            ))}
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex justify-end">
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md whitespace-nowrap"
            >
              <Save className="w-3.5 h-3.5" />
              <span>{saving ? 'Speichert…' : 'SSO-Einstellungen speichern'}</span>
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
