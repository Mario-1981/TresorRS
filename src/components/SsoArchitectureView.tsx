import React, { useEffect, useState } from 'react';
import { Check, Code2, Copy, FolderSync, Save, ShieldCheck } from 'lucide-react';
import { api } from '../api';
import type { PublicUser, RustSourceFile, SsoConfig, VaultPolicyConfig } from '../types';
import { formatDateTime } from '../utils/password';

interface SsoArchitectureViewProps {
  currentUser: PublicUser;
}

type SubTab = 'sso' | 'policy' | 'rust';

export function SsoArchitectureView({ currentUser }: SsoArchitectureViewProps) {
  const isAdmin = currentUser.role === 'admin';
  const [tab, setTab] = useState<SubTab>(isAdmin ? 'sso' : 'rust');

  // SSO Config state
  const [config, setConfig] = useState<SsoConfig | null>(null);
  const [secretConfigured, setSecretConfigured] = useState(false);
  const [redirectUri, setRedirectUri] = useState('');
  const [samlAcsUrl, setSamlAcsUrl] = useState('');
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Vault & WebDAV Policy state
  const [policy, setPolicy] = useState<VaultPolicyConfig | null>(null);
  const [savingPolicy, setSavingPolicy] = useState(false);

  // Rust source inspector
  const [rustFiles, setRustFiles] = useState<RustSourceFile[]>([]);
  const [selectedRustFile, setSelectedRustFile] = useState<string>('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    const load = async () => {
      try {
        const [rustRes, ssoRes, policyRes] = await Promise.all([
          api.getRustFiles(),
          isAdmin ? api.getSsoConfig() : Promise.resolve(null),
          isAdmin ? api.getPolicy() : Promise.resolve(null),
        ]);
        setRustFiles(rustRes.files);
        if (rustRes.files.length > 0) {
          setSelectedRustFile(rustRes.files[0].path);
        }
        if (ssoRes) {
          setConfig(ssoRes.config);
          setSecretConfigured(ssoRes.oidcClientSecretConfigured);
          setRedirectUri(ssoRes.redirectUri);
          setSamlAcsUrl(ssoRes.samlAcsUrl);
        }
        if (policyRes) {
          setPolicy(policyRes.policy);
        }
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
      const res = await api.updateSsoConfig(config);
      setConfig(res.config);
      setNotice('SSO-Konfiguration gespeichert.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Speichern fehlgeschlagen');
    } finally {
      setSaving(false);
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

  const activeRustFile = rustFiles.find((f) => f.path === selectedRustFile) || rustFiles[0] || null;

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
        {isAdmin && (
          <>
            <button
              type="button"
              onClick={() => setTab('sso')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                tab === 'sso'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              SSO-Anbindung (OIDC / SAML)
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
          </>
        )}
        <button
          type="button"
          onClick={() => setTab('rust')}
          className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
            tab === 'rust'
              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          Rust-Backend &amp; Self-Hosting ({rustFiles.length} Dateien)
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

          <div className="space-y-3 pt-2">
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

      {/* SSO CONFIG */}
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
                  Single Sign-On & automatische KDBX4-Provisionierung
                </h2>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Verbinden Sie Keycloak, Authentik, Microsoft Entra ID oder Okta. Beim ersten SSO-Login wird
                automatisch eine KDBX4-Datei samt 32-Zeichen-Passwort und WebDAV-Token angelegt.
              </p>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              Aktualisiert: {formatDateTime(config.updatedAt)}
            </span>
          </div>

          <div className="grid sm:grid-cols-2 gap-4">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Protokoll</span>
              <select
                value={config.protocol}
                onChange={(e) => setConfig({ ...config, protocol: e.target.value as 'oidc' | 'saml' })}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              >
                <option value="oidc">OpenID Connect (OIDC / OAuth 2.0 + PKCE)</option>
                <option value="saml">SAML 2.0 Identity Provider</option>
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Anbieter-Bezeichnung</span>
              <input
                type="text"
                value={config.providerName}
                onChange={(e) => setConfig({ ...config, providerName: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>

            <label className="block space-y-1 sm:col-span-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Issuer / Discovery URL (HTTPS)
              </span>
              <input
                type="url"
                value={config.issuerUrl}
                onChange={(e) => setConfig({ ...config, issuerUrl: e.target.value })}
                placeholder="https://sso.unternehmen.de/realms/tresor"
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Client ID</span>
              <input
                type="text"
                value={config.clientId}
                onChange={(e) => setConfig({ ...config, clientId: e.target.value })}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">OIDC Scopes</span>
              <input
                type="text"
                value={config.scopes}
                onChange={(e) => setConfig({ ...config, scopes: e.target.value })}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Gruppen-Claim-Name im ID-Token
              </span>
              <input
                type="text"
                value={config.groupClaim}
                onChange={(e) => setConfig({ ...config, groupClaim: e.target.value })}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Administrator-Gruppenwert
              </span>
              <input
                type="text"
                value={config.adminGroupValue}
                onChange={(e) => setConfig({ ...config, adminGroupValue: e.target.value })}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
              />
            </label>
          </div>

          {/* Read-only callback URLs & Env secret status */}
          <div className="grid sm:grid-cols-2 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
            <div className="space-y-1">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                {config.protocol === 'oidc' ? 'OIDC Redirect URI' : 'SAML ACS URL'}
              </span>
              <div className="flex items-center justify-between gap-2 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                <code className="text-xs font-mono truncate">
                  {config.protocol === 'oidc' ? redirectUri : samlAcsUrl}
                </code>
                <button
                  type="button"
                  onClick={() => void copyText('cb-url', config.protocol === 'oidc' ? redirectUri : samlAcsUrl)}
                  className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                >
                  {copiedKey === 'cb-url' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            <div className="space-y-1">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                Client Secret (<code className="font-mono">OIDC_CLIENT_SECRET</code>)
              </span>
              <div className="px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-xs">
                {secretConfigured ? (
                  <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                    Über Server-Umgebungsvariable konfiguriert
                  </span>
                ) : (
                  <span className="text-slate-600 dark:text-slate-400">
                    Nicht gesetzt (über Server-Secret <code className="font-mono">OIDC_CLIENT_SECRET</code> hinterlegen)
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="grid sm:grid-cols-2 gap-3 pt-2">
            {(
              [
                ['enabled', 'Single Sign-On aktivieren'],
                ['autoProvisionUsers', 'Neue Benutzer & KDBX4 beim ersten SSO-Login automatisch anlegen'],
                ['allowLocalFallback', 'Lokale Passwort-Anmeldung als Fallback erlauben'],
                ['demoIdpEnabled', 'Integrierten OIDC Test-IdP auf der Anmeldeseite aktivieren'],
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

      {/* RUST BACKEND SOURCE INSPECTOR */}
      {tab === 'rust' && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <Code2 className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  Native Rust-Server-Implementierung (Axum · keepass KDBX4 · dav-server · openidconnect)
                </h2>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Der vollständige Rust-Quellcode befindet sich im Verzeichnis <code className="font-mono">/rust-backend</code>{' '}
                und implementiert dasselbe API-, KDBX4- und WebDAV-Protokoll für den produktiven Self-Hosting-Betrieb mit{' '}
                <code className="font-mono">cargo build --release</code> oder Docker.
              </p>
            </div>
          </div>

          <div className="grid lg:grid-cols-12 min-h-[460px]">
            <div className="lg:col-span-3 border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-slate-800 divide-y divide-slate-200 dark:divide-slate-800">
              {rustFiles.map((file) => (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setSelectedRustFile(file.path)}
                  className={`w-full text-left px-4 py-2.5 text-xs font-mono transition-colors ${
                    activeRustFile?.path === file.path
                      ? 'bg-blue-50/80 dark:bg-blue-950/40 text-blue-800 dark:text-blue-300 font-medium'
                      : 'text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                  }`}
                >
                  {file.path}
                </button>
              ))}
            </div>

            <div className="lg:col-span-9 flex flex-col">
              {activeRustFile ? (
                <>
                  <div className="px-4 py-2.5 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                    <span className="text-xs font-mono text-slate-600 dark:text-slate-400">
                      {activeRustFile.path}
                    </span>
                    <button
                      type="button"
                      onClick={() => void copyText(activeRustFile.path, activeRustFile.content)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      {copiedKey === activeRustFile.path ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-600" />
                          <span>Kopiert</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Kopieren</span>
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="p-4 text-xs font-mono bg-slate-950 text-slate-100 overflow-x-auto flex-1 max-h-[540px] leading-relaxed">
                    {activeRustFile.content}
                  </pre>
                </>
              ) : (
                <div className="p-8 text-xs text-slate-500">Keine Rust-Quelldateien gefunden.</div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
