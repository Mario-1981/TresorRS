import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Database,
  Folder,
  FolderPlus,
  FolderSync,
  KeyRound,
  Lock,
  LogOut,
  Menu,
  Moon,
  Pencil,
  Plus,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { api, setAuthToken, setUnauthorizedHandler } from './api';
import { getFolderAncestorIds, getFolderSubtreeIds } from './utils/folders';
import { AuthView } from './components/AuthView';
import { ChangePasswordModal } from './components/ChangePasswordModal';
import { DatabaseView } from './components/DatabaseView';
import { DuplicatesView } from './components/DuplicatesView';
import { FolderManageModal } from './components/FolderManageModal';
import { OfflineBanner } from './components/OfflineBanner';
import { PWAInstallButton } from './components/PWAInstallButton';
import { SharesView } from './components/SharesView';
import { SsoArchitectureView } from './components/SsoArchitectureView';
import { UsersGroupsView } from './components/UsersGroupsView';
import { VaultView } from './components/VaultView';
import { WebDavView } from './components/WebDavView';
import type {
  AuthStatusResponse,
  OutgoingShare,
  PublicUser,
  VaultEntry,
  VaultFolder,
  VaultPayload,
} from './types';

type SectionId = 'vault' | 'duplicates' | 'shares' | 'webdav' | 'users' | 'database' | 'sso';

export default function App() {
  const [darkMode, setDarkMode] = useState(false);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [currentUser, setCurrentUser] = useState<PublicUser | null>(null);
  const [bannerNotice, setBannerNotice] = useState<string | null>(null);

  const [activeSection, setActiveSection] = useState<SectionId>('vault');
  const [selectedFolderId, setSelectedFolderId] = useState<string>('all');
  const [focusEntryId, setFocusEntryId] = useState<string | null>(null);
  const [vault, setVault] = useState<VaultPayload | null>(null);
  const [vaultLoading, setVaultLoading] = useState(false);
  const [outgoingShares, setOutgoingShares] = useState<OutgoingShare[]>([]);
  const [createEntryNonce, setCreateEntryNonce] = useState(0);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [changePasswordOpen, setChangePasswordOpen] = useState(false);
  const [passwordPolicyWarning, setPasswordPolicyWarning] = useState(false);
  const [folderModal, setFolderModal] = useState<
    | { mode: 'create'; parentFolderId?: string | null }
    | { mode: 'edit' | 'delete'; folder: VaultFolder }
    | null
  >(null);
  const [collapsedFolderIds, setCollapsedFolderIds] = useState<Set<string>>(() => new Set());
  const [ssoAuthError, setSsoAuthError] = useState<string | null>(null);
  const [exchangingSso, setExchangingSso] = useState(false);
  const [restoringSession, setRestoringSession] = useState(true);
  const lastKeepaliveAtRef = useRef<number>(Date.now());

  const toggleFolderCollapse = useCallback((folderId: string) => {
    setCollapsedFolderIds((prev) => {
      const next = new Set(prev);
      if (next.has(folderId)) {
        next.delete(folderId);
      } else {
        next.add(folderId);
      }
      return next;
    });
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    const themeMeta = document.querySelector('meta[name="theme-color"]');
    if (themeMeta) {
      themeMeta.setAttribute('content', darkMode ? '#0f172a' : '#ffffff');
    }
    const statusBarMeta = document.querySelector('meta[name="apple-mobile-web-app-status-bar-style"]');
    if (statusBarMeta) {
      statusBarMeta.setAttribute('content', darkMode ? 'black-translucent' : 'default');
    }
  }, [darkMode]);

  const loadStatus = useCallback(async () => {
    setStatusError(null);
    try {
      const s = await api.getAuthStatus();
      setAuthStatus(s);
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : 'Server nicht erreichbar');
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  // Restore active session from HttpOnly cookie on initial load / page reload / PWA resume
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('sso_code')) {
      setRestoringSession(false);
      return;
    }
    let cancelled = false;
    api
      .restoreSession()
      .then((me) => {
        if (!cancelled) {
          lastKeepaliveAtRef.current = Date.now();
          setCurrentUser(me.user);
        }
      })
      .catch(() => {
        // No active session cookie — stay on login view
      })
      .finally(() => {
        if (!cancelled) {
          setRestoringSession(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const ssoCode = params.get('sso_code');
    const ssoError = params.get('sso_error');
    if (!ssoCode && !ssoError) return;

    // Immediately scrub OIDC callback params from URL history
    window.history.replaceState({}, '', window.location.pathname);

    if (ssoError) {
      setSsoAuthError(ssoError);
      return;
    }

    if (ssoCode) {
      setExchangingSso(true);
      setSsoAuthError(null);
      api
        .exchangeOidcCode(ssoCode)
        .then((res) => {
          setAuthToken(res.token);
          setCurrentUser(res.user);
          setActiveSection('vault');
          setSelectedFolderId('all');
          setPasswordPolicyWarning(false);
          setBannerNotice(
            res.provisioned
              ? 'Neues SSO-Konto automatisch angelegt — persönliche KDBX4-Datei und automatisches Passwort wurden generiert.'
              : 'Erfolgreich per OpenID Connect angemeldet.'
          );
          void loadStatus();
        })
        .catch((err) => {
          setSsoAuthError(err instanceof Error ? err.message : 'OIDC-Anmeldung fehlgeschlagen');
        })
        .finally(() => {
          setExchangingSso(false);
        });
    }
  }, [loadStatus]);

  const loadVault = useCallback(async () => {
    setVaultLoading(true);
    try {
      const data = await api.getVault();
      setVault(data);
    } catch {
      // Errors surfaced inside view if needed
    } finally {
      setVaultLoading(false);
    }
  }, []);

  const loadOutgoingShares = useCallback(async () => {
    try {
      const data = await api.getShares();
      setOutgoingShares(data.outgoing);
    } catch {
      // ignore transient share-status error
    }
  }, []);

  const refreshCurrentUser = useCallback(async () => {
    try {
      const me = await api.getMe();
      setCurrentUser(me.user);
    } catch {
      // ignore transient error
    }
  }, []);

  useEffect(() => {
    if (currentUser) {
      lastKeepaliveAtRef.current = Date.now();
      void loadVault();
      void loadOutgoingShares();
    }
  }, [currentUser?.id, loadVault, loadOutgoingShares]);

  // Cleanly handle genuine server-side 401 session expiry without logging out on transient network errors
  useEffect(() => {
    if (!currentUser) {
      setUnauthorizedHandler(null);
      return;
    }
    setUnauthorizedHandler(() => {
      setAuthToken(null);
      setCurrentUser(null);
      setVault(null);
      setOutgoingShares([]);
      setBannerNotice(null);
      setPasswordPolicyWarning(false);
      setChangePasswordOpen(false);
      setCreateEntryNonce(0);
      setSsoAuthError('Ihre Sitzung ist abgelaufen. Bitte melden Sie sich erneut an.');
    });
    return () => setUnauthorizedHandler(null);
  }, [currentUser]);

  // Keep active session sliding while the app is open or returned to the foreground
  useEffect(() => {
    if (!currentUser) return;

    const pingSession = () => {
      if (document.visibilityState === 'hidden') return;
      const now = Date.now();
      if (now - lastKeepaliveAtRef.current < 2 * 60 * 1000) return;
      lastKeepaliveAtRef.current = now;
      api
        .getMe()
        .then((me) => {
          setCurrentUser(me.user);
        })
        .catch(() => {
          // Transient offline/network errors never log the user out; real 401 is handled via unauthorizedHandler
        });
    };

    const intervalId = window.setInterval(pingSession, 4 * 60 * 1000);
    const handleVisibility = () => {
      if (document.visibilityState === 'visible') {
        pingSession();
      }
    };
    document.addEventListener('visibilitychange', handleVisibility);
    return () => {
      window.clearInterval(intervalId);
      document.removeEventListener('visibilitychange', handleVisibility);
    };
  }, [currentUser?.id]);

  const handleAuthenticated = (user: PublicUser, notice?: string, passwordPolicyCompliant?: boolean) => {
    setCurrentUser(user);
    setActiveSection('vault');
    setSelectedFolderId('all');
    setPasswordPolicyWarning(user.authSource === 'local' && passwordPolicyCompliant === false);
    if (notice) setBannerNotice(notice);
    void loadStatus();
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore network error on logout
    }
    setAuthToken(null);
    setCurrentUser(null);
    setVault(null);
    setOutgoingShares([]);
    setBannerNotice(null);
    setPasswordPolicyWarning(false);
    setChangePasswordOpen(false);
    setCreateEntryNonce(0);
    void loadStatus();
  };

  const duplicateEntryCount = useMemo(() => {
    if (!vault) return 0;
    const counts = new Map<string, number>();
    for (const entry of vault.entries) {
      if (!entry.password) continue;
      counts.set(entry.password, (counts.get(entry.password) || 0) + 1);
    }
    let affected = 0;
    for (const c of counts.values()) {
      if (c >= 2) affected += c;
    }
    return affected;
  }, [vault]);

  const handleOpenEntryFromDuplicates = useCallback((entry: VaultEntry) => {
    setSelectedFolderId(entry.folderId);
    setFocusEntryId(entry.id);
    setActiveSection('vault');
  }, []);

  const handleCreateModalRequestHandled = useCallback(() => {
    setCreateEntryNonce(0);
  }, []);

  if (statusError) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center p-6">
        <div className="max-w-md w-full bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-4">
          <h1 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
            Verbindungsfehler
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">{statusError}</p>
          <button
            type="button"
            onClick={() => void loadStatus()}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md"
          >
            Erneut versuchen
          </button>
        </div>
      </div>
    );
  }

  if (!authStatus || exchangingSso || restoringSession) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center">
        <span className="text-xs text-slate-500 dark:text-slate-400">
          {exchangingSso
            ? 'OpenID-Connect-Anmeldung wird abgeschlossen…'
            : restoringSession
              ? 'Sitzung wird geprüft…'
              : 'TresorRS wird initialisiert…'}
        </span>
      </div>
    );
  }

  if (!currentUser) {
    return (
      <AuthView
        status={authStatus}
        darkMode={darkMode}
        initialError={ssoAuthError}
        onClearInitialError={() => setSsoAuthError(null)}
        onToggleDark={() => setDarkMode((d) => !d)}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const sectionLabels: Record<SectionId, string> = {
    vault: 'KDBX4-Tresor',
    duplicates: 'Doppelte Passwörter',
    shares: 'Freigaben',
    webdav: 'WebDAV & KeePass',
    users: 'Benutzer & Gruppen',
    database: 'Datenbank & Speicher',
    sso: 'SSO & Richtlinien',
  };

  const selectedFolderName =
    selectedFolderId === 'all'
      ? 'Alle Einträge'
      : selectedFolderId === 'trash'
        ? 'Papierkorb'
        : vault?.folders.find((f) => f.id === selectedFolderId)?.path || 'Alle Einträge';

  const navItems: Array<{
    id: SectionId;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    count?: number;
  }> = [
    { id: 'vault', label: 'Tresor', icon: KeyRound },
    {
      id: 'duplicates',
      label: 'Doppelte Passwörter',
      icon: ShieldAlert,
      count: duplicateEntryCount > 0 ? duplicateEntryCount : undefined,
    },
    { id: 'shares', label: 'Freigaben', icon: Share2 },
    { id: 'webdav', label: 'WebDAV & KeePass', icon: FolderSync },
    { id: 'users', label: 'Benutzer & Gruppen', icon: Users },
    ...(currentUser.role === 'admin'
      ? [
          { id: 'database' as SectionId, label: 'Datenbank & Speicher', icon: Database },
          { id: 'sso' as SectionId, label: 'SSO & Richtlinien', icon: ShieldCheck },
        ]
      : []),
  ];

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 pt-safe pb-safe">
      <div className="h-14 px-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0">
        <div className="flex items-center gap-2.5 whitespace-nowrap">
          <Lock className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" aria-hidden="true" />
          <span className="font-display text-base font-semibold tracking-tight text-slate-900 dark:text-white">
            TresorRS
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden p-2 -mr-2 min-w-[44px] min-h-[44px] flex items-center justify-center text-slate-500 hover:text-slate-900 dark:hover:text-white rounded-md"
          aria-label="Menü schließen"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto px-3 py-4 space-y-6">
        <nav className="space-y-1" aria-label="Hauptnavigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveSection(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 lg:py-2 min-h-[44px] lg:min-h-0 text-sm font-medium rounded-md transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-800 dark:text-blue-300'
                    : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0 truncate">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.count !== undefined && (
                  <span className="font-mono tabular-nums text-xs text-amber-700 dark:text-amber-400 shrink-0">
                    {item.count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Vault Folder Tree */}
        {vault && (
          <div className="space-y-1.5 pt-4 border-t border-slate-200 dark:border-slate-800">
            <div className="px-3 flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                KDBX4-Ordner
              </span>
              <button
                type="button"
                onClick={() => {
                  setFolderModal({ mode: 'create', parentFolderId: null });
                  setMobileMenuOpen(false);
                }}
                title="Neuen Ordner anlegen"
                aria-label="Neuen Ordner anlegen"
                className="p-1 text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded transition-colors"
              >
                <FolderPlus className="w-3.5 h-3.5" />
              </button>
            </div>
            <button
              type="button"
              onClick={() => {
                setActiveSection('vault');
                setSelectedFolderId('all');
                setMobileMenuOpen(false);
              }}
              className={`w-full flex items-center justify-between gap-2 px-3 py-1.5 text-xs rounded-md transition-colors ${
                activeSection === 'vault' && selectedFolderId === 'all'
                  ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-white font-medium'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/60'
              }`}
            >
              <span className="flex items-center gap-2 truncate">
                <Folder className="w-3.5 h-3.5 shrink-0" />
                <span className="truncate">Alle Einträge</span>
              </span>
              <span className="font-mono tabular-nums text-[11px] text-slate-400">
                {vault.entries.length}
              </span>
            </button>

            {(() => {
              const FOLDER_DEPTH_PADDING = ['pl-0', 'pl-3.5', 'pl-7', 'pl-10', 'pl-12', 'pl-14'] as const;
              const hasAnySubfolders = vault.folders.some((f) => f.childFolderCount > 0);
              return vault.folders.map((folder) => {
                const ancestors = getFolderAncestorIds(vault.folders, folder.id);
                if (ancestors.some((ancestorId) => collapsedFolderIds.has(ancestorId))) {
                  return null;
                }
                const hasChildren = folder.childFolderCount > 0;
                const isCollapsed = collapsedFolderIds.has(folder.id);
                const depthIndent = FOLDER_DEPTH_PADDING[Math.min(folder.depth, FOLDER_DEPTH_PADDING.length - 1)];

                const active = activeSection === 'vault' && selectedFolderId === folder.id;
                const subtreeIds = getFolderSubtreeIds(vault.folders, folder.id);
                const folderDirectShares = outgoingShares.filter(
                  (s) => s.itemType === 'folder' && s.sourceItemId === folder.id
                );
                const folderEntryIds = new Set(
                  vault.entries.filter((e) => subtreeIds.has(e.folderId)).map((e) => e.id)
                );
                const sharedEntryCountInFolder = new Set(
                  outgoingShares
                    .filter((s) => s.itemType === 'entry' && folderEntryIds.has(s.sourceItemId))
                    .map((s) => s.sourceItemId)
                ).size;
                const folderShareTitle =
                  folderDirectShares.length > 0
                    ? `Ordner geteilt mit ${folderDirectShares
                        .map((s) => (s.targetType === 'group' ? `Gruppe: ${s.targetName}` : s.targetName))
                        .join(', ')}`
                    : sharedEntryCountInFolder > 0
                      ? `${sharedEntryCountInFolder} geteilte ${
                          sharedEntryCountInFolder === 1 ? 'Eintrag' : 'Einträge'
                        } in diesem Ordner`
                      : folder.path;

                return (
                  <div
                    key={folder.id}
                    className={`group flex items-center gap-0.5 rounded-md transition-colors ${depthIndent} ${
                      active
                        ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-white font-medium'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                    }`}
                  >
                    {hasChildren ? (
                      <button
                        type="button"
                        onClick={() => toggleFolderCollapse(folder.id)}
                        aria-label={
                          isCollapsed
                            ? `Unterordner von ${folder.name} aufklappen`
                            : `Unterordner von ${folder.name} einklappen`
                        }
                        aria-expanded={!isCollapsed}
                        className="ml-1 p-1 text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 rounded shrink-0"
                      >
                        {isCollapsed ? (
                          <ChevronRight className="w-3 h-3" />
                        ) : (
                          <ChevronDown className="w-3 h-3" />
                        )}
                      </button>
                    ) : hasAnySubfolders ? (
                      <span className="ml-1 w-5 shrink-0" aria-hidden="true" />
                    ) : null}
                    <button
                      type="button"
                      title={folderShareTitle}
                      onClick={() => {
                        setActiveSection('vault');
                        setSelectedFolderId(folder.id);
                        setMobileMenuOpen(false);
                      }}
                      className={`flex-1 min-w-0 flex items-center justify-between gap-1.5 ${
                        hasAnySubfolders ? 'pl-1' : 'pl-3'
                      } pr-1.5 py-2 lg:py-1.5 text-xs text-left`}
                    >
                      <span className="flex items-center gap-2 min-w-0 truncate">
                        <Folder className="w-3.5 h-3.5 shrink-0" />
                        <span className="truncate">{folder.name}</span>
                      </span>
                      <span className="flex items-center gap-1.5 shrink-0">
                        {(folderDirectShares.length > 0 || sharedEntryCountInFolder > 0) && (
                          <Share2
                            className={`w-3 h-3 shrink-0 ${
                              folderDirectShares.length > 0
                                ? 'text-blue-700 dark:text-blue-400'
                                : 'text-slate-400 dark:text-slate-500'
                            }`}
                            aria-label={folderShareTitle}
                          />
                        )}
                        <span
                          className="font-mono tabular-nums text-[11px] text-slate-400"
                          title={
                            folder.totalEntryCount !== folder.entryCount
                              ? `${folder.entryCount} direkt · ${folder.totalEntryCount} inkl. Unterordner`
                              : undefined
                          }
                        >
                          {folder.totalEntryCount}
                        </span>
                      </span>
                    </button>
                    {!folder.isRoot && (
                      <div className="flex items-center pr-1 shrink-0 opacity-100 lg:opacity-0 lg:group-hover:opacity-100 lg:focus-within:opacity-100 transition-opacity">
                        <button
                          type="button"
                          onClick={() => {
                            setFolderModal({ mode: 'create', parentFolderId: folder.id });
                            setMobileMenuOpen(false);
                          }}
                          title={`Unterordner in „${folder.name}“ anlegen`}
                          aria-label={`Unterordner in ${folder.name} anlegen`}
                          className="p-1.5 lg:p-1 text-slate-400 hover:text-blue-700 dark:hover:text-blue-400 rounded transition-colors"
                        >
                          <FolderPlus className="w-3 h-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setFolderModal({ mode: 'edit', folder });
                            setMobileMenuOpen(false);
                          }}
                          title={`Ordner „${folder.name}“ bearbeiten oder verschieben`}
                          aria-label={`Ordner ${folder.name} bearbeiten`}
                          className="p-1.5 lg:p-1 text-slate-400 hover:text-slate-900 dark:hover:text-white rounded transition-colors"
                        >
                          <Pencil className="w-3 h-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setFolderModal({ mode: 'delete', folder });
                            setMobileMenuOpen(false);
                          }}
                          title={`Ordner „${folder.name}“ löschen`}
                          aria-label={`Ordner ${folder.name} löschen`}
                          className="p-1.5 lg:p-1 text-slate-400 hover:text-red-600 dark:hover:text-red-400 rounded transition-colors"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </div>
                    )}
                  </div>
                );
              });
            })()}

            <div className="pt-1.5 mt-1.5 border-t border-slate-200 dark:border-slate-800">
              <button
                type="button"
                onClick={() => {
                  setActiveSection('vault');
                  setSelectedFolderId('trash');
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center justify-between gap-2 px-3 py-2 lg:py-1.5 text-xs rounded-md transition-colors ${
                  activeSection === 'vault' && selectedFolderId === 'trash'
                    ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-white font-medium'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                }`}
              >
                <span className="flex items-center gap-2 truncate">
                  <Trash2 className="w-3.5 h-3.5 shrink-0" />
                  <span className="truncate">Papierkorb</span>
                </span>
                <span
                  className={`font-mono tabular-nums text-[11px] ${
                    (vault.recycleBin?.itemCount ?? 0) > 0
                      ? 'text-amber-700 dark:text-amber-400 font-semibold'
                      : 'text-slate-400'
                  }`}
                >
                  {vault.recycleBin?.itemCount ?? 0}
                </span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Signed-in User Footer */}
      <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5 shrink-0">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
            {currentUser.displayName}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
            {currentUser.username} · {currentUser.role === 'admin' ? 'Administrator' : 'Mitglied'}
          </div>
        </div>
        <PWAInstallButton variant="sidebar" onAction={() => setMobileMenuOpen(false)} />
        {currentUser.authSource === 'local' && (
          <button
            type="button"
            onClick={() => {
              setChangePasswordOpen(true);
              setMobileMenuOpen(false);
            }}
            className="w-full inline-flex items-center justify-center gap-1.5 px-2.5 py-2 min-h-[44px] lg:min-h-0 lg:py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <KeyRound className="w-3.5 h-3.5 shrink-0" />
            <span>Passwort ändern</span>
          </button>
        )}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setDarkMode((d) => !d)}
            className="flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-2 min-h-[44px] lg:min-h-0 lg:py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            <span>{darkMode ? 'Hell' : 'Dunkel'}</span>
          </button>
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-2 min-h-[44px] lg:min-h-0 lg:py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Abmelden</span>
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-dvh bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex pl-safe pr-safe">
      {/* Desktop / iPad Landscape Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-dvh">{sidebarContent}</aside>

      {/* Mobile & iPad Portrait Sidebar Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-72 max-w-[85vw] h-dvh shrink-0">{sidebarContent}</div>
          <div className="flex-1 bg-slate-950/50" onClick={() => setMobileMenuOpen(false)} />
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb on Left, Single Primary Action on Right */}
        <header className="sticky top-0 z-30 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 pt-safe">
          <div className="h-12 sm:h-14 px-4 sm:px-6 flex items-center justify-between gap-4 sm:gap-6">
            <div className="flex items-center gap-2 sm:gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                className="lg:hidden p-2 -ml-2 min-w-[44px] min-h-[44px] flex items-center justify-center text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
                aria-label="Navigation öffnen"
              >
                <Menu className="w-5 h-5" />
              </button>
              <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0 truncate">
                <span className="hidden sm:inline text-slate-500 dark:text-slate-400 whitespace-nowrap">TresorRS</span>
                <span className="hidden sm:inline text-slate-300 dark:text-slate-700" aria-hidden="true">/</span>
                <span className="font-medium text-slate-900 dark:text-white truncate">
                  {sectionLabels[activeSection]}
                </span>
                {activeSection === 'vault' && (
                  <>
                    <span className="text-slate-300 dark:text-slate-700 hidden sm:inline" aria-hidden="true">/</span>
                    <span className="text-slate-600 dark:text-slate-400 truncate hidden sm:inline">
                      {selectedFolderName}
                    </span>
                  </>
                )}
              </nav>
            </div>

            <div className="flex items-center gap-2 sm:gap-3 shrink-0">
              {activeSection === 'vault' ? (
                <button
                  type="button"
                  onClick={() => setCreateEntryNonce((n) => n + 1)}
                  className="inline-flex items-center gap-1.5 px-3 sm:px-3.5 py-2 min-h-[40px] sm:min-h-0 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Neuer Eintrag</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => setActiveSection('vault')}
                  className="inline-flex items-center gap-1.5 px-3 sm:px-3.5 py-2 min-h-[40px] sm:min-h-0 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>Zum Tresor</span>
                </button>
              )}
            </div>
          </div>
        </header>

        <OfflineBanner />

        <main className="flex-1 w-full max-w-[1280px] mx-auto px-4 sm:px-6 pt-5 sm:pt-6 pb-24 md:pb-6 space-y-6">
          {passwordPolicyWarning && (
            <div className="p-3.5 text-xs text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 rounded-md flex flex-wrap items-center justify-between gap-3">
              <span>
                Ihr aktuelles Web-Anmeldepasswort entspricht nicht der Passwortrichtlinie (mindestens 8 Zeichen sowie
                3 von 4 Zeichenarten: Großbuchstaben, Kleinbuchstaben, Zahlen, Sonderzeichen).
              </span>
              <div className="flex items-center gap-3 shrink-0">
                <button
                  type="button"
                  onClick={() => setChangePasswordOpen(true)}
                  className="px-3 py-1.5 text-xs font-medium text-white bg-amber-700 hover:bg-amber-800 rounded-md whitespace-nowrap"
                >
                  Passwort jetzt ändern
                </button>
                <button
                  type="button"
                  onClick={() => setPasswordPolicyWarning(false)}
                  className="underline whitespace-nowrap"
                >
                  Später
                </button>
              </div>
            </div>
          )}

          {bannerNotice && (
            <div className="p-3.5 text-xs text-blue-900 dark:text-blue-200 bg-blue-50 dark:bg-blue-950/40 border border-blue-200 dark:border-blue-900 rounded-md flex items-center justify-between gap-4">
              <span>{bannerNotice}</span>
              <button
                type="button"
                onClick={() => setBannerNotice(null)}
                className="text-xs font-medium underline whitespace-nowrap shrink-0"
              >
                Schließen
              </button>
            </div>
          )}

          {activeSection === 'vault' && (
            <VaultView
              currentUser={currentUser}
              vault={vault}
              outgoingShares={outgoingShares}
              loading={vaultLoading}
              selectedFolderId={selectedFolderId}
              onSelectFolder={setSelectedFolderId}
              onVaultUpdated={setVault}
              onSharesChanged={() => void loadOutgoingShares()}
              onOpenWebDav={() => setActiveSection('webdav')}
              onOpenShares={() => setActiveSection('shares')}
              onCreateFolder={(parentFolderId) =>
                setFolderModal({ mode: 'create', parentFolderId: parentFolderId ?? null })
              }
              onEditFolder={(folder) => setFolderModal({ mode: 'edit', folder })}
              onDeleteFolder={(folder) => setFolderModal({ mode: 'delete', folder })}
              createModalRequestNonce={createEntryNonce}
              onCreateModalRequestHandled={handleCreateModalRequestHandled}
              focusEntryId={focusEntryId}
              onFocusEntryHandled={() => setFocusEntryId(null)}
            />
          )}

          {activeSection === 'duplicates' && (
            <DuplicatesView
              vault={vault}
              loading={vaultLoading}
              onVaultUpdated={setVault}
              onOpenEntryInVault={handleOpenEntryFromDuplicates}
              onOpenVault={() => setActiveSection('vault')}
            />
          )}

          {activeSection === 'shares' && (
            <SharesView
              currentUser={currentUser}
              vault={vault}
              onVaultUpdated={setVault}
              onSharesChanged={() => void loadOutgoingShares()}
              onOpenVault={() => setActiveSection('vault')}
            />
          )}

          {activeSection === 'webdav' && <WebDavView onVaultChanged={() => void loadVault()} />}

          {activeSection === 'users' && (
            <UsersGroupsView
              currentUser={currentUser}
              onVaultChanged={() => void loadVault()}
              onCurrentUserRefresh={() => void refreshCurrentUser()}
            />
          )}

          {activeSection === 'database' && <DatabaseView currentUser={currentUser} />}

          {activeSection === 'sso' && <SsoArchitectureView currentUser={currentUser} />}
        </main>
      </div>

      {/* Compact Mobile Thumb-Zone Bottom Navigation (iPhone & Android phones) */}
      <nav
        aria-label="Mobilnavigation"
        className="md:hidden fixed bottom-0 left-0 right-0 z-40 bg-white/95 dark:bg-slate-900/95 backdrop-blur-md border-t border-slate-200 dark:border-slate-800 pb-safe"
      >
        <div className="grid grid-cols-4 h-14">
          <button
            type="button"
            onClick={() => setActiveSection('vault')}
            className={`flex flex-col items-center justify-center gap-0.5 min-h-[44px] text-[10px] font-medium transition-colors ${
              activeSection === 'vault'
                ? 'text-blue-700 dark:text-blue-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            <KeyRound className="w-5 h-5" />
            <span>Tresor</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveSection('duplicates')}
            className={`flex flex-col items-center justify-center gap-0.5 min-h-[44px] text-[10px] font-medium transition-colors ${
              activeSection === 'duplicates'
                ? 'text-blue-700 dark:text-blue-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            <span className="relative inline-flex items-center justify-center">
              <ShieldAlert className="w-5 h-5" />
              {duplicateEntryCount > 0 && (
                <span className="ml-1 font-mono tabular-nums text-[10px] font-semibold text-amber-700 dark:text-amber-400">
                  {duplicateEntryCount}
                </span>
              )}
            </span>
            <span>Duplikate</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveSection('shares')}
            className={`flex flex-col items-center justify-center gap-0.5 min-h-[44px] text-[10px] font-medium transition-colors ${
              activeSection === 'shares'
                ? 'text-blue-700 dark:text-blue-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            <Share2 className="w-5 h-5" />
            <span>Freigaben</span>
          </button>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            className={`flex flex-col items-center justify-center gap-0.5 min-h-[44px] text-[10px] font-medium transition-colors ${
              mobileMenuOpen ||
              activeSection === 'webdav' ||
              activeSection === 'users' ||
              activeSection === 'database' ||
              activeSection === 'sso'
                ? 'text-blue-700 dark:text-blue-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            <Menu className="w-5 h-5" />
            <span>Mehr</span>
          </button>
        </div>
      </nav>

      {changePasswordOpen && (
        <ChangePasswordModal
          onClose={() => setChangePasswordOpen(false)}
          onSaved={(msg) => {
            setChangePasswordOpen(false);
            setPasswordPolicyWarning(false);
            setBannerNotice(msg);
          }}
        />
      )}

      {folderModal && vault && (
        <FolderManageModal
          mode={folderModal.mode}
          folder={folderModal.mode === 'create' ? null : folderModal.folder}
          initialParentFolderId={folderModal.mode === 'create' ? folderModal.parentFolderId ?? null : null}
          allFolders={vault.folders}
          folderShareCount={
            folderModal.mode === 'create'
              ? 0
              : outgoingShares.filter(
                  (s) => s.itemType === 'folder' && s.sourceItemId === folderModal.folder.id
                ).length
          }
          onClose={() => setFolderModal(null)}
          onCreated={(updatedVault, folderId, folderPath) => {
            setVault(updatedVault);
            setActiveSection('vault');
            setSelectedFolderId(folderId);
            const ancestorsToExpand = getFolderAncestorIds(updatedVault.folders, folderId);
            if (ancestorsToExpand.length > 0) {
              setCollapsedFolderIds((prev) => {
                const next = new Set(prev);
                for (const id of ancestorsToExpand) next.delete(id);
                return next;
              });
            }
            setFolderModal(null);
            setBannerNotice(`Ordner „${folderPath}“ wurde angelegt.`);
          }}
          onUpdated={(updatedVault, folderId, folderPath, updatedShareCount, moved, renamed) => {
            setVault(updatedVault);
            const ancestorsToExpand = getFolderAncestorIds(updatedVault.folders, folderId);
            if (ancestorsToExpand.length > 0) {
              setCollapsedFolderIds((prev) => {
                const next = new Set(prev);
                for (const id of ancestorsToExpand) next.delete(id);
                return next;
              });
            }
            setFolderModal(null);
            if (updatedShareCount > 0) {
              void loadOutgoingShares();
            }
            if (moved && renamed) {
              setBannerNotice(`Ordner wurde umbenannt und nach „${folderPath}“ verschoben.`);
            } else if (moved) {
              setBannerNotice(`Ordner wurde nach „${folderPath}“ verschoben.`);
            } else {
              setBannerNotice(`Ordner wurde in „${folderPath}“ umbenannt.`);
            }
          }}
          onDeleted={(updatedVault, deletedFolderId, movedToFolderId, movedEntriesCount, removedShareCount) => {
            setVault(updatedVault);
            const stillExists =
              selectedFolderId === 'all' ||
              selectedFolderId === 'trash' ||
              updatedVault.folders.some((f) => f.id === selectedFolderId);
            if (selectedFolderId === deletedFolderId || !stillExists) {
              setSelectedFolderId(movedToFolderId || 'all');
            }
            if (removedShareCount > 0) {
              void loadOutgoingShares();
            }
            const deletedLabel = folderModal.mode === 'delete' ? folderModal.folder.path : 'Ordner';
            setFolderModal(null);
            if (movedEntriesCount > 0) {
              const targetName =
                updatedVault.folders.find((f) => f.id === movedToFolderId)?.path || 'Zielordner';
              setBannerNotice(
                `Ordner „${deletedLabel}“ wurde gelöscht (${movedEntriesCount} ${
                  movedEntriesCount === 1 ? 'Eintrag' : 'Einträge'
                } nach „${targetName}“ verschoben).`
              );
            } else {
              setBannerNotice(`Ordner „${deletedLabel}“ wurde gelöscht.`);
            }
          }}
        />
      )}
    </div>
  );
}
