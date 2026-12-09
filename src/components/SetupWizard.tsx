import React, { useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  FolderSync,
  KeyRound,
  Lock,
  Moon,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sun,
  Trash2,
  UserCheck,
  Users,
} from 'lucide-react';
import { api, setAuthToken } from '../api';
import type {
  AuthStatusResponse,
  BootstrapResponse,
  InitialGroupInput,
  PublicUser,
  VaultPolicyConfig,
} from '../types';
import {
  evaluateLoginPasswordPolicy,
  evaluatePasswordStrength,
  generateSecurePassword,
} from '../utils/password';
import { PasswordPolicyChecklist } from './PasswordPolicyChecklist';

interface SetupWizardProps {
  status: AuthStatusResponse;
  darkMode: boolean;
  onToggleDark: () => void;
  onCompleted: (user: PublicUser, notice?: string) => void;
}

const STEPS = [
  { id: 1, title: 'Administrator-Konto', subtitle: 'Zugang & Master-Rolle', icon: UserCheck },
  { id: 2, title: 'KDBX4 & WebDAV', subtitle: 'Verschlüsselung & Sync', icon: FolderSync },
  { id: 3, title: 'Gruppen & Daten', subtitle: 'Teams & Erstbefüllung', icon: Users },
  { id: 4, title: 'Single Sign-On', subtitle: 'OIDC / SAML Anbieter', icon: ShieldCheck },
  { id: 5, title: 'Zusammenfassung', subtitle: 'Prüfen & Einrichten', icon: CheckCircle2 },
] as const;

const SSO_PRESETS = [
  {
    id: 'keycloak',
    label: 'Keycloak',
    providerName: 'Keycloak SSO',
    issuerUrl: 'https://sso.unternehmen.example/realms/tresor',
    groupClaim: 'groups',
    scopes: 'openid profile email groups',
  },
  {
    id: 'authentik',
    label: 'Authentik',
    providerName: 'Authentik Enterprise',
    issuerUrl: 'https://auth.unternehmen.example/application/o/tresor-rs/',
    groupClaim: 'groups',
    scopes: 'openid profile email groups',
  },
  {
    id: 'entra',
    label: 'Microsoft Entra ID',
    providerName: 'Microsoft Entra ID',
    issuerUrl: 'https://login.microsoftonline.com/<tenant-id>/v2.0',
    groupClaim: 'groups',
    scopes: 'openid profile email',
  },
  {
    id: 'okta',
    label: 'Okta',
    providerName: 'Okta Workforce',
    issuerUrl: 'https://unternehmen.okta.com/oauth2/default',
    groupClaim: 'groups',
    scopes: 'openid profile email groups',
  },
] as const;

const DEFAULT_GROUPS: InitialGroupInput[] = [
  {
    name: 'Infrastruktur',
    description: 'Cloud-Plattformen, Cluster, DNS und Bastion-Zugänge',
    ssoGroupClaimValue: 'tresor-infra',
  },
  {
    name: 'Entwicklung',
    description: 'Git-Repositories, CI/CD-Pipelines und Staging-Datenbanken',
    ssoGroupClaimValue: 'tresor-dev',
  },
  {
    name: 'Finanzen',
    description: 'Zahlungsdienstleister, ERP-Zugänge und Steuerportale',
    ssoGroupClaimValue: 'tresor-finance',
  },
];

export function SetupWizard({ status, darkMode, onToggleDark, onCompleted }: SetupWizardProps) {
  const [step, setStep] = useState<number>(1);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Step 1: Admin Account
  const [username, setUsername] = useState('admin');
  const [displayName, setDisplayName] = useState('System-Administrator');
  const [email, setEmail] = useState('admin@unternehmen.de');
  const [password, setPassword] = useState('');
  const [passwordConfirm, setPasswordConfirm] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  // Step 2: KDBX4 & WebDAV Policy
  const [policy, setPolicy] = useState<VaultPolicyConfig>({
    kdfProfile: 'standard',
    cipher: 'aes256',
    autoPasswordLength: 32,
    webdavEnabled: true,
    webdavRequireAppToken: false,
  });

  // Step 3: Initial Groups & Seed Data
  const [groups, setGroups] = useState<InitialGroupInput[]>(DEFAULT_GROUPS);
  const [seedDemoData, setSeedDemoData] = useState(true);
  const [newGroupName, setNewGroupName] = useState('');
  const [newGroupDesc, setNewGroupDesc] = useState('');
  const [newGroupClaim, setNewGroupClaim] = useState('');

  // Step 4: SSO
  const [ssoEnabled, setSsoEnabled] = useState(true);
  const [ssoProtocol, setSsoProtocol] = useState<'oidc' | 'saml'>('oidc');
  const [ssoProviderName, setSsoProviderName] = useState('Keycloak / Authentik SSO');
  const [ssoIssuerUrl, setSsoIssuerUrl] = useState('https://sso.unternehmen.example/realms/tresor');
  const [ssoClientId, setSsoClientId] = useState('tresor-rs-web');
  const [ssoClientSecret, setSsoClientSecret] = useState('');
  const [ssoScopes, setSsoScopes] = useState('openid profile email groups');
  const [ssoGroupClaim, setSsoGroupClaim] = useState('groups');
  const [ssoAdminGroup, setSsoAdminGroup] = useState('tresor-admins');
  const [ssoAutoProvision, setSsoAutoProvision] = useState(true);
  const [ssoAllowLocal, setSsoAllowLocal] = useState(true);
  const [ssoDemoIdp, setSsoDemoIdp] = useState(true);

  // Completion state (after bootstrap succeeds)
  const [result, setResult] = useState<BootstrapResponse | null>(null);
  const [showKdbxPw, setShowKdbxPw] = useState(false);
  const [showDavToken, setShowDavToken] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [downloadingKdbx, setDownloadingKdbx] = useState(false);

  const pwStrength = evaluatePasswordStrength(password);

  const validateStep = (targetStep: number): string | null => {
    if (targetStep === 1) {
      const cleanUser = username.trim().toLowerCase();
      if (!/^[a-z0-9][a-z0-9._-]{1,48}$/.test(cleanUser)) {
        return 'Benutzername muss 2–49 Zeichen lang sein (a-z, 0-9, ., _, -).';
      }
      if (!displayName.trim()) {
        return 'Bitte geben Sie einen Anzeigenamen ein.';
      }
      if (!email.trim() || !email.includes('@')) {
        return 'Bitte geben Sie eine gültige E-Mail-Adresse ein.';
      }
      const policyCheck = evaluateLoginPasswordPolicy(password);
      if (!policyCheck.valid) {
        return (
          policyCheck.errorMessage ||
          'Das Administrator-Passwort muss mindestens 8 Zeichen lang sein und 3 von 4 Zeichenarten erfüllen.'
        );
      }
      if (password !== passwordConfirm) {
        return 'Die beiden Passwörter stimmen nicht überein.';
      }
    }
    if (targetStep === 4 && ssoEnabled) {
      if (!ssoProviderName.trim()) {
        return 'Bitte geben Sie eine Anbieter-Bezeichnung für SSO an.';
      }
      if (ssoIssuerUrl.trim() && !ssoIssuerUrl.trim().startsWith('https://')) {
        return 'Die SSO Issuer-URL muss mit https:// beginnen.';
      }
    }
    return null;
  };

  const handleNext = () => {
    const err = validateStep(step);
    if (err) {
      setError(err);
      return;
    }
    setError(null);
    setStep((s) => Math.min(5, s + 1));
  };

  const handleBack = () => {
    setError(null);
    setStep((s) => Math.max(1, s - 1));
  };

  const handleJumpToStep = (target: number) => {
    if (target < step) {
      setError(null);
      setStep(target);
      return;
    }
    // Validate intermediate steps before jumping forward
    for (let s = step; s < target; s++) {
      const err = validateStep(s);
      if (err) {
        setError(err);
        return;
      }
    }
    setError(null);
    setStep(target);
  };

  const handleAddGroup = () => {
    const clean = newGroupName.trim();
    if (!clean) return;
    if (groups.some((g) => g.name.toLowerCase() === clean.toLowerCase())) {
      setError(`Gruppe „${clean}“ ist bereits in der Liste.`);
      return;
    }
    setError(null);
    setGroups((prev) => [
      ...prev,
      {
        name: clean,
        description: newGroupDesc.trim(),
        ssoGroupClaimValue: newGroupClaim.trim() || `tresor-${clean.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
      },
    ]);
    setNewGroupName('');
    setNewGroupDesc('');
    setNewGroupClaim('');
  };

  const handleRemoveGroup = (idx: number) => {
    setGroups((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleCompleteSetup = async () => {
    for (const s of [1, 4]) {
      const err = validateStep(s);
      if (err) {
        setError(err);
        setStep(s);
        return;
      }
    }
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.bootstrapAdmin({
        username: username.trim().toLowerCase(),
        email: email.trim().toLowerCase(),
        displayName: displayName.trim(),
        password,
        seedDemoData,
        vaultPolicy: policy,
        initialGroups: groups,
        ssoConfig: {
          enabled: ssoEnabled,
          protocol: ssoProtocol,
          providerName: ssoProviderName.trim(),
          issuerUrl: ssoIssuerUrl.trim(),
          clientId: ssoClientId.trim(),
          ...(ssoClientSecret.trim() ? { oidcClientSecret: ssoClientSecret.trim() } : {}),
          scopes: ssoScopes.trim(),
          groupClaim: ssoGroupClaim.trim(),
          adminGroupValue: ssoAdminGroup.trim(),
          autoProvisionUsers: ssoAutoProvision,
          allowLocalFallback: ssoAllowLocal,
          demoIdpEnabled: ssoDemoIdp,
        },
      });
      setAuthToken(res.token);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Einrichtung fehlgeschlagen');
    } finally {
      setSubmitting(false);
    }
  };

  const copyValue = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
    } catch {
      setError('Zwischenablage nicht verfügbar');
    }
  };

  const handleDownloadKdbx = async () => {
    if (!result) return;
    setDownloadingKdbx(true);
    try {
      await api.downloadKdbx(result.user.username);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download fehlgeschlagen');
    } finally {
      setDownloadingKdbx(false);
    }
  };

  const kdfLabel =
    policy.kdfProfile === 'high'
      ? 'Argon2id (64 MiB · 3 Iterationen)'
      : policy.kdfProfile === 'balanced'
        ? 'Argon2id (32 MiB · 2 Iterationen)'
        : 'Argon2id (16 MiB · 2 Iterationen)';

  const cipherLabel = policy.cipher === 'chacha20' ? 'ChaCha20' : 'AES-256-CBC';

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col">
      {/* Top Bar */}
      <header className="h-14 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-6 flex items-center justify-between gap-8">
        <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
          <Lock className="w-4 h-4 text-blue-700 dark:text-blue-400" aria-hidden="true" />
          <span className="font-display text-base font-semibold tracking-tight">TresorRS</span>
        </div>
        <div className="text-xs text-slate-500 dark:text-slate-400 hidden sm:flex items-center gap-2 whitespace-nowrap">
          <span>Admin-Ersteinrichtungsassistent</span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">
            {result ? 'Abgeschlossen' : `Schritt ${step} von ${STEPS.length}`}
          </span>
        </div>
        <button
          type="button"
          onClick={onToggleDark}
          className="inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
        >
          {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
          <span>{darkMode ? 'Hell' : 'Dunkel'}</span>
        </button>
      </header>

      <main className="flex-1 max-w-5xl w-full mx-auto px-6 py-8 sm:py-10">
        {result ? (
          /* COMPLETION SCREEN */
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 sm:p-8 space-y-6">
            <div className="flex flex-wrap items-start justify-between gap-4 pb-5 border-b border-slate-200 dark:border-slate-800">
              <div className="space-y-1.5">
                <div className="flex items-center gap-2 text-emerald-700 dark:text-emerald-400 text-xs font-medium">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>Ersteinrichtung erfolgreich abgeschlossen</span>
                </div>
                <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-white">
                  TresorRS ist einsatzbereit
                </h1>
                <p className="text-xs text-slate-600 dark:text-slate-400 max-w-2xl leading-relaxed">
                  Das Administrator-Konto <code className="font-mono">{result.user.username}</code>, Ihre
                  persönliche KDBX4-Datei und die Gruppenstruktur wurden angelegt. Notieren oder testen Sie Ihre
                  KeePass-Zugangsdaten unten — sie sind auch jederzeit unter <em>WebDAV &amp; KeePass</em> abrufbar.
                </p>
              </div>
              <button
                type="button"
                onClick={handleDownloadKdbx}
                disabled={downloadingKdbx}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{downloadingKdbx ? 'Lädt…' : `${result.user.username}.kdbx laden`}</span>
              </button>
            </div>

            {error && (
              <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                {error}
              </div>
            )}

            <div className="grid lg:grid-cols-2 gap-6">
              {/* Auto-generated KDBX4 master password */}
              <div className="p-5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-3">
                <div className="flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
                  <KeyRound className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                  <span>Automatisch generiertes KDBX4-Passwort</span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Passwort zum Öffnen Ihrer <code className="font-mono">vault.kdbx</code> in KeePassXC,
                  KeePassDX oder Strongbox ({result.policy.autoPasswordLength} Zeichen · {cipherLabel}).
                </p>
                <div className="flex items-center justify-between gap-2 px-3 py-2.5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md">
                  <code className="text-xs sm:text-sm font-mono text-slate-900 dark:text-slate-100 break-all">
                    {showKdbxPw ? result.credentials.kdbxPassword : '••••••••••••••••••••••••••••••••'}
                  </code>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => setShowKdbxPw((v) => !v)}
                      className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                      aria-label={showKdbxPw ? 'Passwort verbergen' : 'Passwort anzeigen'}
                    >
                      {showKdbxPw ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                    <button
                      type="button"
                      onClick={() => void copyValue('done-kdbx', result.credentials.kdbxPassword)}
                      className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                      aria-label="KDBX4-Passwort kopieren"
                    >
                      {copiedKey === 'done-kdbx' ? (
                        <Check className="w-4 h-4 text-emerald-600" />
                      ) : (
                        <Copy className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                </div>
              </div>

              {/* WebDAV credentials */}
              <div className="p-5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-3">
                <div className="flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
                  <FolderSync className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                  <span>WebDAV-Endpunkt &amp; App-Token</span>
                </div>
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 px-3 py-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md">
                    <code className="text-xs font-mono text-slate-900 dark:text-slate-100 truncate">
                      {result.credentials.webdavFileUrl}
                    </code>
                    <button
                      type="button"
                      onClick={() => void copyValue('done-dav-url', result.credentials.webdavFileUrl)}
                      className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                      aria-label="WebDAV-URL kopieren"
                    >
                      {copiedKey === 'done-dav-url' ? (
                        <Check className="w-3.5 h-3.5 text-emerald-600" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>

                  <div className="flex items-center justify-between gap-2 px-3 py-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md">
                    <code className="text-xs font-mono text-slate-900 dark:text-slate-100 truncate">
                      {showDavToken ? result.credentials.webdavToken : 'trs_••••••••••••••••••••••••'}
                    </code>
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        type="button"
                        onClick={() => setShowDavToken((v) => !v)}
                        className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                        aria-label={showDavToken ? 'Token verbergen' : 'Token anzeigen'}
                      >
                        {showDavToken ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                      <button
                        type="button"
                        onClick={() => void copyValue('done-dav-token', result.credentials.webdavToken)}
                        className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                        aria-label="WebDAV-Token kopieren"
                      >
                        {copiedKey === 'done-dav-token' ? (
                          <Check className="w-3.5 h-3.5 text-emerald-600" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {!status.persistenceConfigured && (
              <div className="p-3.5 text-xs text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
                Hinweis für den Produktivbetrieb: Setzen Sie <code className="font-mono">VAULT_ENCRYPTION_KEY</code>{' '}
                in den Server-Secrets, damit verschlüsselte Kontometadaten dauerhaft über Neustarts erhalten bleiben.
              </div>
            )}

            <div className="pt-2 flex justify-end">
              <button
                type="button"
                onClick={() =>
                  onCompleted(
                    result.user,
                    'Ersteinrichtung abgeschlossen. Ihr persönlicher KDBX4-Tresor und WebDAV-Zugang sind aktiv.'
                  )
                }
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap"
              >
                <span>Weiter zum Tresor</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        ) : (
          /* MULTI-STEP WIZARD LAYOUT */
          <div className="space-y-6">
            <div className="space-y-1.5">
              <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900 dark:text-white">
                Ersteinrichtung für Administratoren
              </h1>
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Konfigurieren Sie in fünf Schritten Ihr Administratorkonto, KDBX4-Verschlüsselungsstandards,
                Team-Gruppen und Single Sign-On.
              </p>
            </div>

            <div className="grid lg:grid-cols-12 gap-6 items-start">
              {/* Left Stepper Navigation */}
              <aside className="lg:col-span-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800 overflow-hidden">
                {STEPS.map((item) => {
                  const isCurrent = step === item.id;
                  const isDone = step > item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => handleJumpToStep(item.id)}
                      className={`w-full text-left px-4 py-3.5 flex items-center gap-3.5 transition-colors ${
                        isCurrent
                          ? 'bg-blue-50/80 dark:bg-blue-950/40'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/60'
                      }`}
                    >
                      <span
                        className={`w-7 h-7 rounded-md flex items-center justify-center text-xs font-mono font-semibold shrink-0 border ${
                          isDone
                            ? 'bg-emerald-600 border-emerald-600 text-white'
                            : isCurrent
                              ? 'bg-blue-700 border-blue-700 text-white'
                              : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {isDone ? <Check className="w-3.5 h-3.5" /> : item.id}
                      </span>
                      <div className="min-w-0">
                        <div
                          className={`text-sm font-medium truncate ${
                            isCurrent
                              ? 'text-blue-900 dark:text-blue-200'
                              : 'text-slate-900 dark:text-slate-100'
                          }`}
                        >
                          {item.title}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                          {item.subtitle}
                        </div>
                      </div>
                    </button>
                  );
                })}
              </aside>

              {/* Right Active Step Panel */}
              <section className="lg:col-span-8 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 sm:p-7 space-y-6">
                {error && (
                  <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md">
                    {error}
                  </div>
                )}

                {/* STEP 1: ADMIN ACCOUNT */}
                {step === 1 && (
                  <div className="space-y-5">
                    <div className="space-y-1">
                      <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                        01. Administrator-Konto festlegen
                      </h2>
                      <p className="text-xs text-slate-600 dark:text-slate-400">
                        Dieses Konto verwaltet Benutzer, Gruppen und SSO-Einstellungen. Ihre persönliche KDBX4-Datei
                        und das Datenbankpasswort werden automatisch getrennt vom Web-Login erzeugt.
                      </p>
                    </div>

                    <div className="grid sm:grid-cols-2 gap-4">
                      <label className="block space-y-1.5">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Benutzername</span>
                        <input
                          type="text"
                          value={username}
                          onChange={(e) => setUsername(e.target.value)}
                          placeholder="admin"
                          className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        />
                      </label>
                      <label className="block space-y-1.5">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Anzeigename</span>
                        <input
                          type="text"
                          value={displayName}
                          onChange={(e) => setDisplayName(e.target.value)}
                          placeholder="Max Mustermann"
                          className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                        />
                      </label>
                    </div>

                    <label className="block space-y-1.5">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">E-Mail-Adresse</span>
                      <input
                        type="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="admin@unternehmen.de"
                        className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                      />
                    </label>

                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Web-Anmeldepasswort (mind. 8 Zeichen, 3 von 4 Zeichenarten)
                        </span>
                        {password && (
                          <span
                            className={`text-xs font-medium tabular-nums ${
                              pwStrength.tone === 'strong'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : pwStrength.tone === 'medium'
                                  ? 'text-amber-700 dark:text-amber-400'
                                  : 'text-red-700 dark:text-red-400'
                            }`}
                          >
                            {pwStrength.label} ({pwStrength.bits} Bit)
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        <div className="relative flex-1">
                          <input
                            type={showPassword ? 'text' : 'password'}
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            placeholder="Starkes Passwort eingeben"
                            autoComplete="new-password"
                            className="w-full pl-3 pr-10 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                          />
                          <button
                            type="button"
                            onClick={() => setShowPassword((v) => !v)}
                            className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-500 hover:text-slate-700 dark:hover:text-slate-300"
                            aria-label={showPassword ? 'Verbergen' : 'Anzeigen'}
                          >
                            {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                          </button>
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            const generated = generateSecurePassword({
                              length: 20,
                              uppercase: true,
                              lowercase: true,
                              digits: true,
                              symbols: true,
                            });
                            setPassword(generated);
                            setPasswordConfirm(generated);
                            setShowPassword(true);
                          }}
                          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-md whitespace-nowrap shrink-0"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                          <span>Generieren</span>
                        </button>
                      </div>
                      <PasswordPolicyChecklist password={password} />
                    </div>

                    <label className="block space-y-1.5">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Passwort bestätigen
                      </span>
                      <input
                        type={showPassword ? 'text' : 'password'}
                        value={passwordConfirm}
                        onChange={(e) => setPasswordConfirm(e.target.value)}
                        placeholder="Passwort wiederholen"
                        autoComplete="new-password"
                        className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                      />
                    </label>
                  </div>
                )}

                {/* STEP 2: KDBX4 & WEBDAV POLICY */}
                {step === 2 && (
                  <div className="space-y-6">
                    <div className="space-y-1">
                      <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                        02. KDBX4-Verschlüsselung &amp; WebDAV-Richtlinien
                      </h2>
                      <p className="text-xs text-slate-600 dark:text-slate-400">
                        Diese Parameter werden bei der Erstellung jeder neuen Benutzer-KDBX4-Datei angewendet und
                        steuern den WebDAV-Zugriff für KeePass-Clients.
                      </p>
                    </div>

                    <div className="space-y-2.5">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Argon2id Schlüsselableitungs-Profil (KDF)
                      </span>
                      <div className="grid sm:grid-cols-3 gap-3">
                        {(
                          [
                            ['standard', 'Web-optimiert', '16 MiB · 2 Iterationen'],
                            ['balanced', 'Ausgewogen', '32 MiB · 2 Iterationen'],
                            ['high', 'Hochsicherheit', '64 MiB · 3 Iterationen'],
                          ] as const
                        ).map(([id, title, spec]) => (
                          <button
                            key={id}
                            type="button"
                            onClick={() => setPolicy({ ...policy, kdfProfile: id })}
                            className={`text-left p-3.5 rounded-md border transition-colors ${
                              policy.kdfProfile === id
                                ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/40'
                                : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                            }`}
                          >
                            <div className="text-xs font-semibold text-slate-900 dark:text-white">{title}</div>
                            <div className="mt-0.5 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                              {spec}
                            </div>
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="grid sm:grid-cols-2 gap-4">
                      <div className="space-y-2">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          KDBX4 Daten-Chiffre
                        </span>
                        <div className="grid grid-cols-2 gap-2">
                          {(
                            [
                              ['aes256', 'AES-256-CBC'],
                              ['chacha20', 'ChaCha20'],
                            ] as const
                          ).map(([id, label]) => (
                            <button
                              key={id}
                              type="button"
                              onClick={() => setPolicy({ ...policy, cipher: id })}
                              className={`px-3 py-2 text-xs font-mono font-medium rounded-md border transition-colors whitespace-nowrap ${
                                policy.cipher === id
                                  ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/40 text-blue-900 dark:text-blue-200'
                                  : 'border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300'
                              }`}
                            >
                              {label}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div className="space-y-2">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Länge automatisches KDBX4-Passwort
                        </span>
                        <div className="grid grid-cols-3 gap-2">
                          {([24, 32, 40] as const).map((len) => (
                            <button
                              key={len}
                              type="button"
                              onClick={() => setPolicy({ ...policy, autoPasswordLength: len })}
                              className={`px-3 py-2 text-xs font-mono tabular-nums font-medium rounded-md border transition-colors whitespace-nowrap ${
                                policy.autoPasswordLength === len
                                  ? 'border-blue-700 dark:border-blue-500 bg-blue-50/70 dark:bg-blue-950/40 text-blue-900 dark:text-blue-200'
                                  : 'border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300'
                              }`}
                            >
                              {len} Zeichen
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
                      <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={policy.webdavEnabled}
                          onChange={(e) => setPolicy({ ...policy, webdavEnabled: e.target.checked })}
                          className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-blue-700"
                        />
                        <span>
                          <strong>WebDAV-Endpunkt aktivieren</strong> — Gibt die persönliche{' '}
                          <code className="font-mono">vault.kdbx</code> unter{' '}
                          <code className="font-mono">/webdav/&lt;benutzer&gt;/vault.kdbx</code> für KeePassXC,
                          KeePassDX und Strongbox frei.
                        </span>
                      </label>

                      <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          disabled={!policy.webdavEnabled}
                          checked={policy.webdavRequireAppToken}
                          onChange={(e) => setPolicy({ ...policy, webdavRequireAppToken: e.target.checked })}
                          className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-blue-700 disabled:opacity-50"
                        />
                        <span>
                          <strong>Strikter App-Token-Modus für WebDAV</strong> — Erlaubt bei HTTP Basic Auth
                          ausschließlich das dedizierte WebDAV-App-Token (kein Fallback auf lokales Web-Passwort).
                        </span>
                      </label>
                    </div>
                  </div>
                )}

                {/* STEP 3: INITIAL GROUPS & SEED DATA */}
                {step === 3 && (
                  <div className="space-y-5">
                    <div className="space-y-1">
                      <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                        03. Gruppen &amp; Team-Struktur anlegen
                      </h2>
                      <p className="text-xs text-slate-600 dark:text-slate-400">
                        Legen Sie die ersten Benutzergruppen und deren SSO-Claim-Zuordnungen für die Organisation
                        und automatische Benutzerzuweisung fest. Jeder Benutzer erhält seine eigene KDBX4-Datei.
                      </p>
                    </div>

                    <div className="border border-slate-200 dark:border-slate-800 rounded-md divide-y divide-slate-200 dark:divide-slate-800">
                      {groups.length === 0 ? (
                        <div className="p-4 text-xs text-slate-500 dark:text-slate-400 text-center">
                          Keine initialen Gruppen ausgewählt — Sie können Gruppen später jederzeit anlegen.
                        </div>
                      ) : (
                        groups.map((grp, idx) => (
                          <div key={`${grp.name}-${idx}`} className="px-4 py-3 flex items-center justify-between gap-4">
                            <div className="min-w-0 space-y-0.5">
                              <div className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                                {grp.name}
                              </div>
                              <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                                {grp.description || 'Keine Beschreibung'}
                                {grp.ssoGroupClaimValue && (
                                  <>
                                    {' · '}
                                    <code className="font-mono">{grp.ssoGroupClaimValue}</code>
                                  </>
                                )}
                              </div>
                            </div>
                            <button
                              type="button"
                              onClick={() => handleRemoveGroup(idx)}
                              className="p-1.5 text-slate-400 hover:text-red-600 dark:hover:text-red-400 rounded shrink-0"
                              aria-label={`Gruppe ${grp.name} entfernen`}
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          </div>
                        ))
                      )}
                    </div>

                    <div className="grid sm:grid-cols-12 gap-2.5 items-end">
                      <label className="sm:col-span-4 block space-y-1">
                        <span className="text-xs text-slate-600 dark:text-slate-400">Neue Gruppe</span>
                        <input
                          type="text"
                          value={newGroupName}
                          onChange={(e) => setNewGroupName(e.target.value)}
                          placeholder="z. B. Sicherheit"
                          className="w-full px-2.5 py-1.5 text-xs bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                        />
                      </label>
                      <label className="sm:col-span-4 block space-y-1">
                        <span className="text-xs text-slate-600 dark:text-slate-400">Beschreibung</span>
                        <input
                          type="text"
                          value={newGroupDesc}
                          onChange={(e) => setNewGroupDesc(e.target.value)}
                          placeholder="Zuständigkeit"
                          className="w-full px-2.5 py-1.5 text-xs bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                        />
                      </label>
                      <label className="sm:col-span-3 block space-y-1">
                        <span className="text-xs text-slate-600 dark:text-slate-400">SSO-Claim</span>
                        <input
                          type="text"
                          value={newGroupClaim}
                          onChange={(e) => setNewGroupClaim(e.target.value)}
                          placeholder="tresor-sec"
                          className="w-full px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                        />
                      </label>
                      <div className="sm:col-span-1">
                        <button
                          type="button"
                          onClick={handleAddGroup}
                          className="w-full inline-flex items-center justify-center p-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md"
                          aria-label="Gruppe hinzufügen"
                        >
                          <Plus className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
                      <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={seedDemoData}
                          onChange={(e) => setSeedDemoData(e.target.checked)}
                          className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-blue-700"
                        />
                        <span>
                          <strong>Beispieldaten &amp; Test-Benutzer anlegen</strong> — Befüllt den Admin-Tresor mit
                          realistischen KeePassXC-Demo-Einträgen (inkl. TOTP, SSH-Key, Passkey, Anhängen und
                          Zusatzattributen) sowie zwei Beispielkonten (
                          <code className="font-mono">lena.bergmann</code>, <code className="font-mono">jonas.weber</code>).
                        </span>
                      </label>
                    </div>
                  </div>
                )}

                {/* STEP 4: SINGLE SIGN-ON */}
                {step === 4 && (
                  <div className="space-y-5">
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="space-y-1">
                        <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                          04. Single Sign-On (OIDC / SAML 2.0)
                        </h2>
                        <p className="text-xs text-slate-600 dark:text-slate-400">
                          Optional direkt einrichten oder später in den Einstellungen konfigurieren.
                        </p>
                      </div>
                      <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-800 dark:text-slate-200 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={ssoEnabled}
                          onChange={(e) => setSsoEnabled(e.target.checked)}
                          className="rounded border-slate-300 dark:border-slate-600 text-blue-700"
                        />
                        <span>SSO aktivieren</span>
                      </label>
                    </div>

                    {ssoEnabled ? (
                      <div className="space-y-4">
                        <div className="space-y-1.5">
                          <span className="text-xs text-slate-600 dark:text-slate-400">Schnellvorlage wählen</span>
                          <div className="flex flex-wrap gap-2">
                            {SSO_PRESETS.map((preset) => (
                              <button
                                key={preset.id}
                                type="button"
                                onClick={() => {
                                  setSsoProtocol('oidc');
                                  setSsoProviderName(preset.providerName);
                                  setSsoIssuerUrl(preset.issuerUrl);
                                  setSsoGroupClaim(preset.groupClaim);
                                  setSsoScopes(preset.scopes);
                                }}
                                className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors whitespace-nowrap"
                              >
                                {preset.label}
                              </button>
                            ))}
                          </div>
                        </div>

                        <div className="grid sm:grid-cols-2 gap-4">
                          <label className="block space-y-1">
                            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Protokoll</span>
                            <select
                              value={ssoProtocol}
                              onChange={(e) => setSsoProtocol(e.target.value as 'oidc' | 'saml')}
                              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                            >
                              <option value="oidc">OpenID Connect (OIDC + PKCE)</option>
                              <option value="saml">SAML 2.0</option>
                            </select>
                          </label>
                          <label className="block space-y-1">
                            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                              Anbietername
                            </span>
                            <input
                              type="text"
                              value={ssoProviderName}
                              onChange={(e) => setSsoProviderName(e.target.value)}
                              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                            />
                          </label>
                        </div>

                        <label className="block space-y-1">
                          <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                            Issuer / Discovery URL (HTTPS)
                          </span>
                          <input
                            type="url"
                            value={ssoIssuerUrl}
                            onChange={(e) => setSsoIssuerUrl(e.target.value)}
                            className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                          />
                        </label>

                        <div className="grid sm:grid-cols-3 gap-4">
                          <label className="block space-y-1">
                            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Client ID</span>
                            <input
                              type="text"
                              value={ssoClientId}
                              onChange={(e) => setSsoClientId(e.target.value)}
                              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                            />
                          </label>
                          <label className="block space-y-1">
                            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                              Gruppen-Claim
                            </span>
                            <input
                              type="text"
                              value={ssoGroupClaim}
                              onChange={(e) => setSsoGroupClaim(e.target.value)}
                              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                            />
                          </label>
                          <label className="block space-y-1">
                            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                              Admin-Gruppe
                            </span>
                            <input
                              type="text"
                              value={ssoAdminGroup}
                              onChange={(e) => setSsoAdminGroup(e.target.value)}
                              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                            />
                          </label>
                        </div>

                        {ssoProtocol === 'oidc' && (
                          <label className="block space-y-1">
                            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                              OIDC Client Secret (optional, wird AES-256-GCM verschlüsselt gespeichert)
                            </span>
                            <input
                              type="password"
                              value={ssoClientSecret}
                              onChange={(e) => setSsoClientSecret(e.target.value)}
                              autoComplete="new-password"
                              maxLength={1024}
                              placeholder="Optionales Client Secret Ihres Identity Providers"
                              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                            />
                          </label>
                        )}

                        <div className="space-y-2 pt-2">
                          <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={ssoAutoProvision}
                              onChange={(e) => setSsoAutoProvision(e.target.checked)}
                              className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-blue-700"
                            />
                            <span>
                              Neue SSO-Benutzer beim ersten Login automatisch anlegen (inkl. KDBX4-Datei &amp; Passwort)
                            </span>
                          </label>
                          <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={ssoAllowLocal}
                              onChange={(e) => setSsoAllowLocal(e.target.checked)}
                              className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-blue-700"
                            />
                            <span>Lokale Anmeldung als Admin-Notfallzugang aktiviert lassen</span>
                          </label>
                          <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={ssoDemoIdp}
                              onChange={(e) => setSsoDemoIdp(e.target.checked)}
                              className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-blue-700"
                            />
                            <span>Integrierten OIDC Test-IdP zum sofortigen Ausprobieren auf der Anmeldeseite aktivieren</span>
                          </label>
                        </div>
                      </div>
                    ) : (
                      <div className="p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-xs text-slate-600 dark:text-slate-400">
                        Single Sign-On ist deaktiviert. Benutzer melden sich zunächst lokal an — SSO lässt sich
                        jederzeit im Admin-Bereich unter <em>SSO &amp; Richtlinien</em> aktivieren.
                      </div>
                    )}
                  </div>
                )}

                {/* STEP 5: REVIEW SUMMARY */}
                {step === 5 && (
                  <div className="space-y-5">
                    <div className="space-y-1">
                      <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                        05. Konfiguration prüfen &amp; abschließen
                      </h2>
                      <p className="text-xs text-slate-600 dark:text-slate-400">
                        Überprüfen Sie Ihre Angaben. Beim Abschluss wird Ihr Administratorkonto angelegt, Ihre echte
                        KDBX4-Datei erzeugt und der Ersteinrichtungsassistent dauerhaft gesperrt.
                      </p>
                    </div>

                    <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md text-xs">
                      <div className="p-4 flex items-start justify-between gap-4">
                        <div className="space-y-1">
                          <div className="font-semibold text-slate-900 dark:text-white">Administrator-Konto</div>
                          <div className="text-slate-600 dark:text-slate-400">
                            {displayName} · <code className="font-mono">{username.trim().toLowerCase()}</code> ·{' '}
                            {email}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => setStep(1)}
                          className="text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                        >
                          Ändern
                        </button>
                      </div>

                      <div className="p-4 flex items-start justify-between gap-4">
                        <div className="space-y-1">
                          <div className="font-semibold text-slate-900 dark:text-white">
                            KDBX4 &amp; WebDAV-Richtlinien
                          </div>
                          <div className="text-slate-600 dark:text-slate-400 font-mono">
                            {kdfLabel} · {cipherLabel} · {policy.autoPasswordLength}-Zeichen-Passwort ·{' '}
                            {policy.webdavEnabled
                              ? policy.webdavRequireAppToken
                                ? 'WebDAV aktiv (nur App-Token)'
                                : 'WebDAV aktiv'
                              : 'WebDAV deaktiviert'}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => setStep(2)}
                          className="text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                        >
                          Ändern
                        </button>
                      </div>

                      <div className="p-4 flex items-start justify-between gap-4">
                        <div className="space-y-1">
                          <div className="font-semibold text-slate-900 dark:text-white">Gruppen &amp; Erstbefüllung</div>
                          <div className="text-slate-600 dark:text-slate-400">
                            {groups.length > 0 ? groups.map((g) => g.name).join(', ') : 'Keine initialen Gruppen'} ·{' '}
                            {seedDemoData ? 'Mit Beispieldaten' : 'Leerer Start'}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => setStep(3)}
                          className="text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                        >
                          Ändern
                        </button>
                      </div>

                      <div className="p-4 flex items-start justify-between gap-4">
                        <div className="space-y-1">
                          <div className="font-semibold text-slate-900 dark:text-white">Single Sign-On</div>
                          <div className="text-slate-600 dark:text-slate-400">
                            {ssoEnabled
                              ? `${ssoProviderName} (${ssoProtocol.toUpperCase()}) · ${ssoAutoProvision ? 'Auto-Provisionierung aktiv' : 'Manuelle Benutzeranlage'}`
                              : 'Deaktiviert (lokale Anmeldung)'}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => setStep(4)}
                          className="text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                        >
                          Ändern
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                {/* Wizard Footer Actions */}
                <div className="pt-5 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
                  {step > 1 ? (
                    <button
                      type="button"
                      onClick={handleBack}
                      disabled={submitting}
                      className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap"
                    >
                      <ArrowLeft className="w-3.5 h-3.5" />
                      <span>Zurück</span>
                    </button>
                  ) : (
                    <span className="text-xs text-slate-500 dark:text-slate-400">
                      Einmalige Erstkonfiguration
                    </span>
                  )}

                  {step < 5 ? (
                    <button
                      type="button"
                      onClick={handleNext}
                      className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap"
                    >
                      <span>Weiter</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={handleCompleteSetup}
                      disabled={submitting}
                      className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap"
                    >
                      <span>{submitting ? 'KDBX4-Tresor wird eingerichtet…' : 'TresorRS jetzt einrichten'}</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </section>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
