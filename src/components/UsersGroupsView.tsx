import React, { useEffect, useState } from 'react';
import {
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Trash2,
  Unlock,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import { api } from '../api';
import type { PublicGroup, PublicUser } from '../types';
import {
  evaluateLoginPasswordPolicy,
  formatBytes,
  formatDateTime,
  generateSecurePassword,
} from '../utils/password';
import { ChangePasswordModal } from './ChangePasswordModal';
import { PasswordPolicyChecklist } from './PasswordPolicyChecklist';

interface UsersGroupsViewProps {
  currentUser: PublicUser;
  onVaultChanged: () => void;
  onCurrentUserRefresh?: () => void;
}

type SubTab = 'users' | 'groups';

export function UsersGroupsView({
  currentUser,
  onVaultChanged,
  onCurrentUserRefresh,
}: UsersGroupsViewProps) {
  const isAdmin = currentUser.role === 'admin';
  const [tab, setTab] = useState<SubTab>(isAdmin ? 'users' : 'groups');
  const [users, setUsers] = useState<PublicUser[]>([]);
  const [groups, setGroups] = useState<PublicGroup[]>([]);
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Create User Modal
  const [userModalOpen, setUserModalOpen] = useState(false);
  const [uUsername, setUUsername] = useState('');
  const [uDisplayName, setUDisplayName] = useState('');
  const [uEmail, setUEmail] = useState('');
  const [uRole, setURole] = useState<'member' | 'admin'>('member');
  const [uAuthSource, setUAuthSource] = useState<'local' | 'oidc' | 'saml'>('local');
  const [uPassword, setUPassword] = useState('');
  const [uCanShare, setUCanShare] = useState(false);
  const [uGroupIds, setUGroupIds] = useState<string[]>([]);
  const [savingUser, setSavingUser] = useState(false);
  const [resetPasswordUser, setResetPasswordUser] = useState<PublicUser | null>(null);

  // Create Group Modal
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [gName, setGName] = useState('');
  const [gDesc, setGDesc] = useState('');
  const [gClaim, setGClaim] = useState('');
  const [gCanShare, setGCanShare] = useState(false);
  const [gMemberIds, setGMemberIds] = useState<string[]>([]);
  const [savingGroup, setSavingGroup] = useState(false);

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const [gRes, uRes] = await Promise.all([
        api.getGroups(),
        isAdmin ? api.getUsers() : Promise.resolve({ users: [currentUser] }),
      ]);
      setGroups(gRes.groups);
      setUsers(uRes.users);
      if (!selectedGroupId && gRes.groups.length > 0) {
        setSelectedGroupId(gRes.groups[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Daten konnten nicht geladen werden');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAdmin]);

  const selectedGroup = groups.find((g) => g.id === selectedGroupId) || groups[0] || null;

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (uAuthSource === 'local') {
      const check = evaluateLoginPasswordPolicy(uPassword);
      if (!check.valid) {
        setError(check.errorMessage || 'Das Passwort erfüllt nicht die Passwortrichtlinie.');
        return;
      }
    }
    setSavingUser(true);
    setError(null);
    try {
      const res = await api.createUser({
        username: uUsername,
        displayName: uDisplayName,
        email: uEmail,
        role: uRole,
        authSource: uAuthSource,
        password: uAuthSource === 'local' ? uPassword : undefined,
        canShare: uCanShare,
        groupIds: uGroupIds,
      });
      setUsers((prev) => [...prev, res.user]);
      setUserModalOpen(false);
      setUUsername('');
      setUDisplayName('');
      setUEmail('');
      setUPassword('');
      setUCanShare(false);
      setUGroupIds([]);
      setNotice(
        `Benutzer "${res.user.username}" angelegt — eigene KDBX4-Datei (${formatBytes(res.user.vaultSizeBytes)}) und automatisches 32-Zeichen-Passwort wurden generiert.`
      );
      void loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Benutzer konnte nicht angelegt werden');
    } finally {
      setSavingUser(false);
    }
  };

  const handleToggleUserActive = async (user: PublicUser) => {
    setError(null);
    try {
      const res = await api.updateUser(user.id, { active: !user.active });
      setUsers((prev) => prev.map((u) => (u.id === user.id ? res.user : u)));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status konnte nicht geändert werden');
    }
  };

  const handleToggleUserRole = async (user: PublicUser) => {
    setError(null);
    try {
      const res = await api.updateUser(user.id, { role: user.role === 'admin' ? 'member' : 'admin' });
      setUsers((prev) => prev.map((u) => (u.id === user.id ? res.user : u)));
      onCurrentUserRefresh?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rolle konnte nicht geändert werden');
    }
  };

  const handleToggleUserCanShare = async (user: PublicUser) => {
    setError(null);
    try {
      const next = !user.canShare;
      const res = await api.updateUser(user.id, { canShare: next });
      setUsers((prev) => prev.map((u) => (u.id === user.id ? res.user : u)));
      setNotice(
        next
          ? `Direktes Freigaberecht für "${user.displayName}" aktiviert.`
          : `Direktes Freigaberecht für "${user.displayName}" deaktiviert.`
      );
      onCurrentUserRefresh?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Freigaberecht konnte nicht geändert werden');
    }
  };

  const handleDeleteUser = async (user: PublicUser) => {
    setError(null);
    try {
      await api.deleteUser(user.id);
      setUsers((prev) => prev.filter((u) => u.id !== user.id));
      setNotice(`Benutzer "${user.username}" und zugehörige KDBX4-Datei wurden entfernt.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Benutzer konnte nicht gelöscht werden');
    }
  };

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingGroup(true);
    setError(null);
    try {
      const res = await api.createGroup({
        name: gName,
        description: gDesc,
        ssoGroupClaimValue: gClaim,
        canShare: gCanShare,
        memberIds: gMemberIds,
      });
      setGroups((prev) => [...prev, res.group]);
      setSelectedGroupId(res.group.id);
      setGroupModalOpen(false);
      setGName('');
      setGDesc('');
      setGClaim('');
      setGCanShare(false);
      setGMemberIds([]);
      setNotice(`Gruppe "${res.group.name}" erstellt.`);
      onVaultChanged();
      onCurrentUserRefresh?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gruppe konnte nicht erstellt werden');
    } finally {
      setSavingGroup(false);
    }
  };

  const handleToggleGroupCanShare = async (group: PublicGroup) => {
    setError(null);
    const next = !group.canShare;
    try {
      const res = await api.updateGroup(group.id, { canShare: next });
      setGroups((prev) => prev.map((g) => (g.id === group.id ? res.group : g)));
      setNotice(
        next
          ? `Mitglieder der Gruppe "${group.name}" dürfen nun Einträge und Ordner teilen.`
          : `Gruppen-Freigaberecht für "${group.name}" deaktiviert.`
      );
      void loadAll();
      onCurrentUserRefresh?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gruppen-Freigaberecht konnte nicht geändert werden');
    }
  };

  const handleToggleGroupMember = async (group: PublicGroup, userId: string) => {
    setError(null);
    const exists = group.memberIds.includes(userId);
    const nextMembers = exists
      ? group.memberIds.filter((id) => id !== userId)
      : [...group.memberIds, userId];
    try {
      const res = await api.updateGroup(group.id, { memberIds: nextMembers });
      setGroups((prev) => prev.map((g) => (g.id === group.id ? res.group : g)));
      setNotice(`Gruppenmitgliedschaft für "${group.name}" aktualisiert.`);
      void loadAll();
      onCurrentUserRefresh?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Mitgliedschaft konnte nicht aktualisiert werden');
    }
  };

  const handleDeleteGroup = async (group: PublicGroup) => {
    setError(null);
    try {
      await api.deleteGroup(group.id);
      setGroups((prev) => prev.filter((g) => g.id !== group.id));
      setSelectedGroupId(null);
      setNotice(`Gruppe "${group.name}" wurde gelöscht.`);
      onCurrentUserRefresh?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gruppe konnte nicht gelöscht werden');
    }
  };

  if (loading && groups.length === 0) {
    return (
      <div className="h-80 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
    );
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md flex items-center justify-between">
          <span>{error}</span>
          <button type="button" onClick={() => setError(null)} className="underline ml-4">
            Schließen
          </button>
        </div>
      )}

      {notice && (
        <div className="p-3 text-xs text-emerald-800 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-md flex items-center justify-between">
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice(null)} className="underline ml-4">
            Schließen
          </button>
        </div>
      )}

      {/* Top Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="inline-flex items-center p-1 bg-slate-200/70 dark:bg-slate-800 rounded-md">
          {isAdmin && (
            <button
              type="button"
              onClick={() => setTab('users')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                tab === 'users'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Benutzer ({users.length})
            </button>
          )}
          <button
            type="button"
            onClick={() => setTab('groups')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              tab === 'groups'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Gruppen ({groups.length})
          </button>
        </div>

        {isAdmin && (
          <div className="flex items-center gap-2">
            {tab === 'users' ? (
              <button
                type="button"
                onClick={() => {
                  setUPassword(
                    generateSecurePassword({
                      length: 18,
                      uppercase: true,
                      lowercase: true,
                      digits: true,
                      symbols: true,
                    })
                  );
                  setUserModalOpen(true);
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <UserPlus className="w-3.5 h-3.5" />
                <span>Neuer Benutzer</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setGroupModalOpen(true)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Neue Gruppe</span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* USERS TAB */}
      {tab === 'users' && isAdmin && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-3 px-4">Benutzer</th>
                <th className="py-3 px-4">Rolle</th>
                <th className="py-3 px-4">Anmeldung</th>
                <th className="py-3 px-4">Gruppen</th>
                <th className="py-3 px-4">Freigaberecht</th>
                <th className="py-3 px-4 text-right">KDBX4-Datei</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4 text-right">Aktionen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {users.map((user) => {
                const userGroupNames = groups
                  .filter((g) => user.groupIds.includes(g.id))
                  .map((g) => g.name);
                const isSelf = user.id === currentUser.id;
                return (
                  <tr
                    key={user.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                  >
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-900 dark:text-slate-100">{user.displayName}</div>
                      <div className="font-mono text-slate-500 dark:text-slate-400">
                        {user.username} · {user.email}
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => void handleToggleUserRole(user)}
                        disabled={isSelf}
                        className="text-slate-800 dark:text-slate-200 hover:underline disabled:no-underline disabled:opacity-70"
                        title={isSelf ? 'Eigene Rolle' : 'Rolle wechseln'}
                      >
                        {user.role === 'admin' ? 'Administrator' : 'Mitglied'}
                      </button>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap text-slate-600 dark:text-slate-300">
                      {user.authSource === 'local'
                        ? 'Lokal'
                        : user.authSource === 'oidc'
                          ? 'OIDC SSO'
                          : 'SAML 2.0'}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300">
                      {userGroupNames.length > 0 ? userGroupNames.join(', ') : '—'}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {user.role === 'admin' ? (
                        <span className="text-slate-500 dark:text-slate-400">Immer (Admin)</span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void handleToggleUserCanShare(user)}
                          className={`hover:underline font-medium ${
                            user.canShare
                              ? 'text-blue-700 dark:text-blue-400'
                              : user.effectiveCanShare
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-slate-500 dark:text-slate-400'
                          }`}
                          title="Direktes Freigaberecht für diesen Benutzer umschalten"
                        >
                          {user.canShare
                            ? 'Direkt erlaubt'
                            : user.effectiveCanShare
                              ? 'Über Gruppe'
                              : 'Nicht erlaubt'}
                        </button>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      <div>{formatBytes(user.vaultSizeBytes)}</div>
                      <div className="text-[11px] text-slate-400">
                        {formatDateTime(user.vaultUpdatedAt).split(',')[0]}
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={
                          user.active
                            ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                            : 'text-red-700 dark:text-red-400 font-medium'
                        }
                      >
                        {user.active ? 'Aktiv' : 'Gesperrt'}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        {user.authSource === 'local' && (
                          <button
                            type="button"
                            onClick={() => setResetPasswordUser(user)}
                            className="p-1.5 text-slate-500 hover:text-blue-700 dark:hover:text-blue-400 rounded"
                            title="Anmeldepasswort ändern"
                            aria-label={`Anmeldepasswort für ${user.username} ändern`}
                          >
                            <KeyRound className="w-3.5 h-3.5" />
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleToggleUserActive(user)}
                          disabled={isSelf}
                          className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-white disabled:opacity-40 rounded"
                          title={user.active ? 'Konto sperren' : 'Konto entsperren'}
                        >
                          {user.active ? <Lock className="w-3.5 h-3.5" /> : <Unlock className="w-3.5 h-3.5" />}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteUser(user)}
                          disabled={isSelf}
                          className="p-1.5 text-slate-500 hover:text-red-600 dark:hover:text-red-400 disabled:opacity-40 rounded"
                          title="Benutzer löschen"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* GROUPS TAB */}
      {tab === 'groups' && (
        <div className="grid lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800 overflow-hidden">
            {groups.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                Noch keine Gruppen vorhanden.
              </div>
            ) : (
              groups.map((grp) => {
                const isSel = selectedGroup?.id === grp.id;
                return (
                  <button
                    key={grp.id}
                    type="button"
                    onClick={() => setSelectedGroupId(grp.id)}
                    className={`w-full text-left px-4 py-3.5 transition-colors space-y-1 ${
                      isSel
                        ? 'bg-blue-50/70 dark:bg-blue-950/30'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/60'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                        {grp.name}
                      </span>
                      <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                        {grp.memberIds.length} Mitgl.
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="truncate">
                        {grp.ssoGroupClaimValue ? `SSO-Claim: ${grp.ssoGroupClaimValue}` : grp.description || 'Team-Gruppe'}
                      </span>
                      {grp.canShare && (
                        <span className="text-[11px] font-medium text-blue-700 dark:text-blue-400 shrink-0">
                          Teilen erlaubt
                        </span>
                      )}
                    </div>
                  </button>
                );
              })
            )}
          </div>

          <div className="lg:col-span-8 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-6">
            {!selectedGroup ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Wählen Sie eine Gruppe aus, um Mitglieder und SSO-Zuordnungen zu verwalten.
              </p>
            ) : (
              <>
                <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <Users className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                      <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                        {selectedGroup.name}
                      </h3>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400">
                      {selectedGroup.description || 'Keine Beschreibung'}
                      {selectedGroup.ssoGroupClaimValue && (
                        <>
                          {' · '}SSO-Claim: <code className="font-mono">{selectedGroup.ssoGroupClaimValue}</code>
                        </>
                      )}
                    </p>
                  </div>

                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => void handleDeleteGroup(selectedGroup)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-red-700 dark:text-red-400 border border-red-200 dark:border-red-900 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-md whitespace-nowrap"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>Gruppe löschen</span>
                    </button>
                  )}
                </div>

                {/* Group Sharing Permission */}
                <div className="px-4 py-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md flex items-center justify-between gap-4">
                  <div className="space-y-0.5">
                    <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      Gruppen-Freigaberecht
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      Erlaubt allen Mitgliedern dieser Gruppe, eigene Einträge oder Ordner nur-lesend im Webinterface zu teilen.
                    </p>
                  </div>
                  {isAdmin ? (
                    <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-800 dark:text-slate-200 cursor-pointer whitespace-nowrap shrink-0">
                      <input
                        type="checkbox"
                        checked={selectedGroup.canShare}
                        onChange={() => void handleToggleGroupCanShare(selectedGroup)}
                        className="rounded border-slate-300 dark:border-slate-600 text-blue-700"
                      />
                      <span>{selectedGroup.canShare ? 'Aktiviert' : 'Deaktiviert'}</span>
                    </label>
                  ) : (
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap shrink-0">
                      {selectedGroup.canShare ? 'Teilen erlaubt' : 'Kein Gruppen-Freigaberecht'}
                    </span>
                  )}
                </div>

                {/* Members */}
                {isAdmin ? (
                  <div className="space-y-2.5">
                    <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                      Mitglieder (Organisation, Gruppen-Freigaben &amp; SSO-Zuordnung)
                    </h4>
                    <div className="grid sm:grid-cols-2 gap-2">
                      {users.map((u) => {
                        const checked = selectedGroup.memberIds.includes(u.id);
                        return (
                          <label
                            key={u.id}
                            className="flex items-center justify-between gap-3 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md cursor-pointer"
                          >
                            <div className="min-w-0">
                              <div className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                                {u.displayName}
                              </div>
                              <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                                {u.username}
                              </div>
                            </div>
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => void handleToggleGroupMember(selectedGroup, u.id)}
                              className="rounded border-slate-300 dark:border-slate-600 text-blue-700"
                            />
                          </label>
                        );
                      })}
                    </div>
                  </div>
                ) : (
                  <div className="text-xs text-slate-600 dark:text-slate-400">
                    Sie sind Mitglied dieser Gruppe ({selectedGroup.memberIds.length} Mitglieder insgesamt). Freigaben
                    an diese Gruppe erscheinen im Menüpunkt Freigaben und werden niemals automatisch in Ihre KDBX4-Datei
                    geschrieben.
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {/* Create User Modal */}
      {userModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 flex items-center justify-center p-4" role="dialog" aria-modal="true">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg max-w-lg w-full">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Neuen Benutzer anlegen
              </h3>
              <button type="button" onClick={() => setUserModalOpen(false)} className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateUser} className="p-6 space-y-4">
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Für den neuen Benutzer wird automatisch eine persönliche KDBX4-Datei mit einem 32-Zeichen-Passwort
                und eigenem WebDAV-Endpunkt erzeugt.
              </p>

              <div className="grid sm:grid-cols-2 gap-4">
                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Benutzername</span>
                  <input
                    type="text"
                    required
                    value={uUsername}
                    onChange={(e) => setUUsername(e.target.value)}
                    placeholder="max.mustermann"
                    className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Anzeigename</span>
                  <input
                    type="text"
                    required
                    value={uDisplayName}
                    onChange={(e) => setUDisplayName(e.target.value)}
                    placeholder="Max Mustermann"
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                  />
                </label>
              </div>

              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">E-Mail</span>
                <input
                  type="email"
                  required
                  value={uEmail}
                  onChange={(e) => setUEmail(e.target.value)}
                  placeholder="max.mustermann@unternehmen.de"
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                />
              </label>

              <div className="grid sm:grid-cols-2 gap-4">
                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Rolle</span>
                  <select
                    value={uRole}
                    onChange={(e) => setURole(e.target.value as 'member' | 'admin')}
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                  >
                    <option value="member">Mitglied</option>
                    <option value="admin">Administrator</option>
                  </select>
                </label>
                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Anmeldequelle</span>
                  <select
                    value={uAuthSource}
                    onChange={(e) => setUAuthSource(e.target.value as 'local' | 'oidc' | 'saml')}
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                  >
                    <option value="local">Lokales Passwort</option>
                    <option value="oidc">OIDC Single Sign-On</option>
                    <option value="saml">SAML 2.0 SSO</option>
                  </select>
                </label>
              </div>

              {uAuthSource === 'local' && (
                <div className="space-y-2">
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      Initiales Web-Login-Passwort
                    </span>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        required
                        minLength={8}
                        value={uPassword}
                        onChange={(e) => setUPassword(e.target.value)}
                        className="flex-1 px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                      />
                      <button
                        type="button"
                        onClick={() =>
                          setUPassword(
                            generateSecurePassword({
                              length: 18,
                              uppercase: true,
                              lowercase: true,
                              digits: true,
                              symbols: true,
                            })
                          )
                        }
                        className="p-2 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800"
                        title="Neues Passwort generieren"
                      >
                        <RefreshCw className="w-4 h-4" />
                      </button>
                    </div>
                  </label>
                  <PasswordPolicyChecklist password={uPassword} />
                </div>
              )}

              {groups.length > 0 && (
                <div className="space-y-1.5">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Gruppenzuordnung</span>
                  <div className="grid sm:grid-cols-2 gap-1.5">
                    {groups.map((g) => (
                      <label key={g.id} className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                        <input
                          type="checkbox"
                          checked={uGroupIds.includes(g.id)}
                          onChange={() =>
                            setUGroupIds((prev) =>
                              prev.includes(g.id) ? prev.filter((id) => id !== g.id) : [...prev, g.id]
                            )
                          }
                          className="rounded border-slate-300 dark:border-slate-600"
                        />
                        <span>{g.name}</span>
                      </label>
                    ))}
                  </div>
                </div>
              )}

              <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={uRole === 'admin' || uCanShare}
                  disabled={uRole === 'admin'}
                  onChange={(e) => setUCanShare(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-600 text-blue-700"
                />
                <span>
                  Darf Einträge und Ordner im Webinterface teilen{' '}
                  {uRole === 'admin' ? '(für Administratoren immer aktiv)' : ''}
                </span>
              </label>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-2">
                <button type="button" onClick={() => setUserModalOpen(false)} className="px-4 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800">
                  Abbrechen
                </button>
                <button
                  type="submit"
                  disabled={savingUser || (uAuthSource === 'local' && !evaluateLoginPasswordPolicy(uPassword).valid)}
                  className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md"
                >
                  {savingUser ? 'KDBX4 wird erstellt…' : 'Benutzer & KDBX4 anlegen'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Create Group Modal */}
      {groupModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 flex items-center justify-center p-4" role="dialog" aria-modal="true">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg max-w-md w-full">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Neue Gruppe erstellen
              </h3>
              <button type="button" onClick={() => setGroupModalOpen(false)} className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateGroup} className="p-6 space-y-4">
              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Gruppenname</span>
                <input
                  type="text"
                  required
                  value={gName}
                  onChange={(e) => setGName(e.target.value)}
                  placeholder="z. B. Sicherheitsteam"
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Beschreibung</span>
                <input
                  type="text"
                  value={gDesc}
                  onChange={(e) => setGDesc(e.target.value)}
                  placeholder="Zuständigkeit oder Abteilung"
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  SSO Gruppen-Claim-Wert (optional)
                </span>
                <input
                  type="text"
                  value={gClaim}
                  onChange={(e) => setGClaim(e.target.value)}
                  placeholder="z. B. tresor-security"
                  className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md"
                />
              </label>
              <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={gCanShare}
                  onChange={(e) => setGCanShare(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-600 text-blue-700"
                />
                <span>Mitglieder dieser Gruppe dürfen Einträge und Ordner teilen</span>
              </label>
              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-2">
                <button type="button" onClick={() => setGroupModalOpen(false)} className="px-4 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 rounded-md">
                  Abbrechen
                </button>
                <button type="submit" disabled={savingGroup} className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md">
                  {savingGroup ? 'Erstellt…' : 'Gruppe anlegen'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {resetPasswordUser && (
        <ChangePasswordModal
          targetUser={resetPasswordUser}
          onClose={() => setResetPasswordUser(null)}
          onSaved={(msg) => {
            setResetPasswordUser(null);
            setNotice(msg);
          }}
        />
      )}
    </div>
  );
}
