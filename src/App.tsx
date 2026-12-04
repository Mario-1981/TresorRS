import React, { useCallback, useEffect, useState } from 'react';
import {
  Database,
  Folder,
  FolderSync,
  KeyRound,
  Lock,
  LogOut,
  Menu,
  Moon,
  Plus,
  Share2,
  ShieldCheck,
  Sun,
  Users,
  X,
} from 'lucide-react';
import { api, setAuthToken } from './api';
import { AuthView } from './components/AuthView';
import { DatabaseView } from './components/DatabaseView';
import { SharesView } from './components/SharesView';
import { SsoArchitectureView } from './components/SsoArchitectureView';
import { UsersGroupsView } from './components/UsersGroupsView';
import { VaultView } from './components/VaultView';
import { WebDavView } from './components/WebDavView';
import type { AuthStatusResponse, OutgoingShare, PublicUser, VaultPayload } from './types';

type SectionId = 'vault' | 'shares' | 'webdav' | 'users' | 'database' | 'sso';

export default function App() {
  const [darkMode, setDarkMode] = useState(false);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [currentUser, setCurrentUser] = useState<PublicUser | null>(null);
  const [bannerNotice, setBannerNotice] = useState<string | null>(null);

  const [activeSection, setActiveSection] = useState<SectionId>('vault');
  const [selectedFolderId, setSelectedFolderId] = useState<string>('all');
  const [vault, setVault] = useState<VaultPayload | null>(null);
  const [vaultLoading, setVaultLoading] = useState(false);
  const [outgoingShares, setOutgoingShares] = useState<OutgoingShare[]>([]);
  const [createEntryNonce, setCreateEntryNonce] = useState(0);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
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
      void loadVault();
      void loadOutgoingShares();
    }
  }, [currentUser?.id, loadVault, loadOutgoingShares]);

  const handleAuthenticated = (user: PublicUser, notice?: string) => {
    setCurrentUser(user);
    setActiveSection('vault');
    setSelectedFolderId('all');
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
    void loadStatus();
  };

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

  if (!authStatus) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center">
        <span className="text-xs text-slate-500 dark:text-slate-400">TresorRS wird initialisiert…</span>
      </div>
    );
  }

  if (!currentUser) {
    return (
      <AuthView
        status={authStatus}
        darkMode={darkMode}
        onToggleDark={() => setDarkMode((d) => !d)}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const sectionLabels: Record<SectionId, string> = {
    vault: 'KDBX4-Tresor',
    shares: 'Freigaben',
    webdav: 'WebDAV & KeePass',
    users: 'Benutzer & Gruppen',
    database: 'Datenbank & Migration',
    sso: 'SSO & Rust-Architektur',
  };

  const selectedFolderName =
    selectedFolderId === 'all'
      ? 'Alle Einträge'
      : vault?.folders.find((f) => f.id === selectedFolderId)?.name || 'Alle Einträge';

  const navItems: Array<{ id: SectionId; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'vault', label: 'Tresor', icon: KeyRound },
    { id: 'shares', label: 'Freigaben', icon: Share2 },
    { id: 'webdav', label: 'WebDAV & KeePass', icon: FolderSync },
    { id: 'users', label: 'Benutzer & Gruppen', icon: Users },
    ...(currentUser.role === 'admin' ? [{ id: 'database' as SectionId, label: 'Datenbank', icon: Database }] : []),
    { id: 'sso', label: 'SSO & Rust-Backend', icon: ShieldCheck },
  ];

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800">
      <div className="h-14 px-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
        <div className="flex items-center gap-2.5 whitespace-nowrap">
          <Lock className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" aria-hidden="true" />
          <span className="font-display text-base font-semibold tracking-tight text-slate-900 dark:text-white">
            TresorRS
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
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
                className={`w-full flex items-center gap-2.5 px-3 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-800 dark:text-blue-300'
                    : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Vault Folder Tree */}
        {vault && (
          <div className="space-y-1.5 pt-4 border-t border-slate-200 dark:border-slate-800">
            <div className="px-3 text-xs font-medium text-slate-500 dark:text-slate-400">
              KDBX4-Ordner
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

            {vault.folders.map((folder) => {
              const active = activeSection === 'vault' && selectedFolderId === folder.id;
              const folderDirectShares = outgoingShares.filter(
                (s) => s.itemType === 'folder' && s.sourceItemId === folder.id
              );
              const folderEntryIds = new Set(
                vault.entries.filter((e) => e.folderId === folder.id).map((e) => e.id)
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
                    : undefined;

              return (
                <button
                  key={folder.id}
                  type="button"
                  title={folderShareTitle}
                  onClick={() => {
                    setActiveSection('vault');
                    setSelectedFolderId(folder.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full flex items-center justify-between gap-2 px-3 py-1.5 text-xs rounded-md transition-colors ${
                    active
                      ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-white font-medium'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                  }`}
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
                    <span className="font-mono tabular-nums text-[11px] text-slate-400">
                      {folder.entryCount}
                    </span>
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Signed-in User Footer */}
      <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
            {currentUser.displayName}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
            {currentUser.username} · {currentUser.role === 'admin' ? 'Administrator' : 'Mitglied'}
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setDarkMode((d) => !d)}
            className="flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            <span>{darkMode ? 'Hell' : 'Dunkel'}</span>
          </button>
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Abmelden</span>
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">{sidebarContent}</aside>

      {/* Mobile Sidebar Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 h-full shrink-0">{sidebarContent}</div>
          <div className="flex-1 bg-slate-950/50" onClick={() => setMobileMenuOpen(false)} />
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb on Left, Single Primary Action on Right */}
        <header className="h-14 sticky top-0 z-30 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 px-6 flex items-center justify-between gap-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 -ml-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
              aria-label="Navigation öffnen"
            >
              <Menu className="w-4 h-4" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0 truncate">
              <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap">TresorRS</span>
              <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">/</span>
              <span className="font-medium text-slate-900 dark:text-white whitespace-nowrap">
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

          <div className="flex items-center gap-3 shrink-0">
            {activeSection === 'vault' ? (
              <button
                type="button"
                onClick={() => setCreateEntryNonce((n) => n + 1)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Neuer Eintrag</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setActiveSection('vault')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span>Zum Tresor</span>
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 w-full max-w-[1280px] mx-auto px-6 py-6 space-y-6">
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
              createModalRequestNonce={createEntryNonce}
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
    </div>
  );
}
