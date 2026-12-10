import type {
  AuthStatusResponse,
  BootstrapResponse,
  DatabaseEngine,
  DatabaseMigrationReport,
  DatabaseStatusDto,
  DatabaseTestResult,
  GeneratedSshKeyResponse,
  ImportDuplicateMode,
  ImportFolderMode,
  ImportFormatHint,
  InitialGroupInput,
  OidcClientSecretSource,
  OidcDiscoveryTestResult,
  OutgoingShare,
  PublicGroup,
  PublicUser,
  RevokeShareEntryRotationPayload,
  RevokeSharePlan,
  RevokeShareResult,
  ShareDirectory,
  ShareFieldOptions,
  ShareImportResponse,
  ShareItemType,
  SharesResponse,
  ShareTargetType,
  SsoConfig,
  SsoConfigUpdatePayload,
  S3ConfigInput,
  StorageBackendType,
  StorageMigrationReport,
  StorageStatusDto,
  StorageTestResult,
  VaultCredentialsResponse,
  VaultEntryUpsertPayload,
  VaultImportPreview,
  VaultImportResult,
  VaultPasskey,
  VaultPayload,
  VaultPolicyConfig,
  WebDavSelfTestResponse,
  WebDavStorageConfigInput,
} from './types';

// Session token is held strictly in JS memory (never localStorage/sessionStorage);
// persistent browser sessions are maintained server-side via HttpOnly cookies.
let sessionToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setAuthToken(token: string | null): void {
  sessionToken = token;
}

export function getAuthToken(): string | null {
  return sessionToken;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  skipUnauthorizedHandler = false
): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set('X-Requested-With', 'TresorRS');
  if (sessionToken) {
    headers.set('Authorization', `Bearer ${sessionToken}`);
  }
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(path, {
    ...options,
    credentials: 'same-origin',
    headers,
  });
  if (!res.ok) {
    if (
      res.status === 401 &&
      !skipUnauthorizedHandler &&
      path !== '/api/auth/login' &&
      path !== '/api/sso/oidc/exchange'
    ) {
      unauthorizedHandler?.();
    }
    let message = `Anfrage fehlgeschlagen (${res.status})`;
    try {
      const data = (await res.json()) as { error?: string };
      if (data.error) message = data.error;
    } catch {
      // keep fallback
    }
    throw new Error(message);
  }
  return (await res.json()) as T;
}

export const api = {
  getAuthStatus: () => apiRequest<AuthStatusResponse>('/api/auth/status'),

  bootstrapAdmin: (payload: {
    username: string;
    email: string;
    displayName: string;
    password: string;
    seedDemoData: boolean;
    vaultPolicy?: Partial<VaultPolicyConfig>;
    initialGroups?: InitialGroupInput[];
    ssoConfig?: SsoConfigUpdatePayload;
  }) =>
    apiRequest<BootstrapResponse>('/api/auth/bootstrap', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  login: (identifier: string, password: string) =>
    apiRequest<{ token: string; user: PublicUser; passwordPolicyCompliant?: boolean }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ identifier, password }),
    }),

  changePassword: (currentPassword: string, newPassword: string) =>
    apiRequest<{ ok: boolean }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword }),
    }),

  startOidcLogin: () =>
    apiRequest<{ authorizationUrl: string; issuer: string }>('/api/sso/oidc/start'),

  exchangeOidcCode: (code: string) =>
    apiRequest<{ token: string; user: PublicUser; provisioned: boolean }>('/api/sso/oidc/exchange', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  testOidcDiscovery: (issuerUrl: string) =>
    apiRequest<OidcDiscoveryTestResult>('/api/sso/test-discovery', {
      method: 'POST',
      body: JSON.stringify({ issuerUrl }),
    }),

  logout: () => apiRequest<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }, true),

  getMe: () =>
    apiRequest<{ user: PublicUser; groups: PublicGroup[]; sessionExpiresAt?: number | null }>('/api/auth/me'),

  restoreSession: () =>
    apiRequest<{ user: PublicUser; groups: PublicGroup[]; sessionExpiresAt?: number | null }>(
      '/api/auth/me',
      {},
      true
    ),

  // Vault
  getVault: () => apiRequest<VaultPayload>('/api/vault'),

  createEntry: (payload: VaultEntryUpsertPayload) =>
    apiRequest<{ entryId: string; vault: VaultPayload }>('/api/vault/entries', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateEntry: (entryId: string, payload: VaultEntryUpsertPayload) =>
    apiRequest<{ entryId: string; vault: VaultPayload }>(`/api/vault/entries/${encodeURIComponent(entryId)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  deleteEntry: (entryId: string, permanent = false) =>
    apiRequest<{ vault: VaultPayload; permanent: boolean }>(
      `/api/vault/entries/${encodeURIComponent(entryId)}${permanent ? '?permanent=true' : ''}`,
      {
        method: 'DELETE',
      }
    ),

  restoreEntryHistory: (entryId: string, historyIndex: number) =>
    apiRequest<{ entryId: string; vault: VaultPayload }>(
      `/api/vault/entries/${encodeURIComponent(entryId)}/history/${historyIndex}/restore`,
      {
        method: 'POST',
      }
    ),

  deleteEntryHistoryItem: (entryId: string, historyIndex: number) =>
    apiRequest<{ entryId: string; vault: VaultPayload }>(
      `/api/vault/entries/${encodeURIComponent(entryId)}/history/${historyIndex}`,
      {
        method: 'DELETE',
      }
    ),

  clearEntryHistory: (entryId: string) =>
    apiRequest<{ entryId: string; removedCount: number; vault: VaultPayload }>(
      `/api/vault/entries/${encodeURIComponent(entryId)}/history`,
      {
        method: 'DELETE',
      }
    ),

  restoreRecycledEntry: (entryId: string, targetFolderId?: string) =>
    apiRequest<{ vault: VaultPayload; targetFolderId: string }>(
      `/api/vault/recycle-bin/entries/${encodeURIComponent(entryId)}/restore`,
      {
        method: 'POST',
        body: JSON.stringify(targetFolderId ? { targetFolderId } : {}),
      }
    ),

  restoreRecycledFolder: (folderId: string) =>
    apiRequest<{ vault: VaultPayload; folderName: string }>(
      `/api/vault/recycle-bin/folders/${encodeURIComponent(folderId)}/restore`,
      {
        method: 'POST',
      }
    ),

  deleteRecycledFolder: (folderId: string) =>
    apiRequest<{ vault: VaultPayload }>(
      `/api/vault/recycle-bin/folders/${encodeURIComponent(folderId)}`,
      {
        method: 'DELETE',
      }
    ),

  emptyRecycleBin: () =>
    apiRequest<{ vault: VaultPayload; deletedEntries: number; deletedFolders: number }>(
      '/api/vault/recycle-bin',
      {
        method: 'DELETE',
      }
    ),

  uploadAttachment: (
    entryId: string,
    payload: { name: string; contentBase64: string; protected?: boolean }
  ) =>
    apiRequest<{ attachmentName: string; vault: VaultPayload }>(
      `/api/vault/entries/${encodeURIComponent(entryId)}/attachments`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),

  deleteAttachment: (entryId: string, filename: string) =>
    apiRequest<{ vault: VaultPayload }>(
      `/api/vault/entries/${encodeURIComponent(entryId)}/attachments/${encodeURIComponent(filename)}`,
      {
        method: 'DELETE',
      }
    ),

  async downloadAttachment(entryId: string, filename: string): Promise<void> {
    const headers = new Headers({ 'X-Requested-With': 'TresorRS' });
    if (sessionToken) {
      headers.set('Authorization', `Bearer ${sessionToken}`);
    }
    const res = await fetch(
      `/api/vault/entries/${encodeURIComponent(entryId)}/attachments/${encodeURIComponent(filename)}`,
      { headers, credentials: 'same-origin' }
    );
    if (!res.ok) {
      throw new Error('Anhang konnte nicht heruntergeladen werden');
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  generateSshKey: (comment?: string) =>
    apiRequest<GeneratedSshKeyResponse>('/api/vault/generate-ssh-key', {
      method: 'POST',
      body: JSON.stringify({ comment }),
    }),

  generatePasskey: (relyingParty: string, username: string) =>
    apiRequest<VaultPasskey>('/api/vault/generate-passkey', {
      method: 'POST',
      body: JSON.stringify({ relyingParty, username }),
    }),

  createFolder: (name: string, parentFolderId?: string | null) =>
    apiRequest<{ folderId: string; vault: VaultPayload }>('/api/vault/folders', {
      method: 'POST',
      body: JSON.stringify({
        name,
        ...(parentFolderId ? { parentFolderId } : {}),
      }),
    }),

  updateFolder: (folderId: string, name: string, parentFolderId?: string | null) =>
    apiRequest<{ folderId: string; vault: VaultPayload; updatedShareCount: number }>(
      `/api/vault/folders/${encodeURIComponent(folderId)}`,
      {
        method: 'PUT',
        body: JSON.stringify({
          name,
          ...(parentFolderId !== undefined ? { parentFolderId } : {}),
        }),
      }
    ),

  deleteFolder: (folderId: string, moveToFolderId?: string) => {
    const query = moveToFolderId
      ? `?moveToFolderId=${encodeURIComponent(moveToFolderId)}`
      : '';
    return apiRequest<{
      vault: VaultPayload;
      movedEntriesCount: number;
      removedShareCount: number;
    }>(`/api/vault/folders/${encodeURIComponent(folderId)}${query}`, {
      method: 'DELETE',
    });
  },

  previewVaultImport: (payload: {
    filename: string;
    contentBase64: string;
    formatHint?: ImportFormatHint;
    kdbxPassword?: string;
    keyFileBase64?: string;
  }) =>
    apiRequest<VaultImportPreview>('/api/vault/import/preview', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  executeVaultImport: (payload: {
    filename: string;
    contentBase64: string;
    formatHint?: ImportFormatHint;
    kdbxPassword?: string;
    keyFileBase64?: string;
    folderMode: ImportFolderMode;
    targetFolderId?: string;
    newFolderName?: string;
    duplicateMode: ImportDuplicateMode;
  }) =>
    apiRequest<VaultImportResult>('/api/vault/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getCredentials: () => apiRequest<VaultCredentialsResponse>('/api/vault/credentials'),

  rotateKdbxPassword: () =>
    apiRequest<{ kdbxPassword: string; kdbxPasswordRotatedAt: string }>('/api/vault/rotate-kdbx-password', {
      method: 'POST',
    }),

  rotateWebDavToken: () =>
    apiRequest<{ webdavToken: string; webdavTokenRotatedAt: string }>('/api/vault/rotate-webdav-token', {
      method: 'POST',
    }),

  runWebDavSelfTest: () =>
    apiRequest<WebDavSelfTestResponse>('/api/vault/webdav-selftest', {
      method: 'POST',
    }),

  async downloadKdbx(username: string): Promise<void> {
    const headers = new Headers({ 'X-Requested-With': 'TresorRS' });
    if (sessionToken) {
      headers.set('Authorization', `Bearer ${sessionToken}`);
    }
    const res = await fetch('/api/vault/download', { headers, credentials: 'same-origin' });
    if (!res.ok) {
      throw new Error('KDBX4-Datei konnte nicht heruntergeladen werden');
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${username}.kdbx`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  // Users
  getUsers: () => apiRequest<{ users: PublicUser[] }>('/api/users'),

  createUser: (payload: {
    username: string;
    email: string;
    displayName: string;
    role: 'admin' | 'member';
    authSource: 'local' | 'oidc';
    password?: string;
    canShare?: boolean;
    groupIds: string[];
  }) =>
    apiRequest<{ user: PublicUser }>('/api/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateUser: (
    id: string,
    payload: {
      displayName?: string;
      email?: string;
      role?: 'admin' | 'member';
      active?: boolean;
      canShare?: boolean;
      groupIds?: string[];
      password?: string;
    }
  ) =>
    apiRequest<{ user: PublicUser }>(`/api/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteUser: (id: string) =>
    apiRequest<{ ok: boolean }>(`/api/users/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Groups
  getGroups: () => apiRequest<{ groups: PublicGroup[] }>('/api/groups'),

  createGroup: (payload: {
    name: string;
    description: string;
    ssoGroupClaimValue: string;
    canShare?: boolean;
    memberIds: string[];
  }) =>
    apiRequest<{ group: PublicGroup }>('/api/groups', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateGroup: (
    id: string,
    payload: {
      name?: string;
      description?: string;
      ssoGroupClaimValue?: string;
      canShare?: boolean;
      memberIds?: string[];
    }
  ) =>
    apiRequest<{ group: PublicGroup }>(`/api/groups/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteGroup: (id: string) =>
    apiRequest<{ ok: boolean }>(`/api/groups/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Read-only Web Shares & Manual One-Time Import
  getShareDirectory: () => apiRequest<ShareDirectory>('/api/shares/recipients'),

  getShares: () => apiRequest<SharesResponse>('/api/shares'),

  createShare: (payload: {
    itemType: ShareItemType;
    sourceItemId: string;
    targetType: ShareTargetType;
    targetId: string;
    note?: string;
    sharedFields?: ShareFieldOptions;
  }) =>
    apiRequest<{ share: OutgoingShare; updated?: boolean }>('/api/shares', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateShare: (
    shareId: string,
    payload: {
      note?: string;
      sharedFields?: ShareFieldOptions;
    }
  ) =>
    apiRequest<{ share: OutgoingShare }>(`/api/shares/${encodeURIComponent(shareId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteShare: (shareId: string) =>
    apiRequest<{ ok: boolean }>(`/api/shares/${encodeURIComponent(shareId)}`, {
      method: 'DELETE',
    }),

  getShareRevokePlan: (shareId: string) =>
    apiRequest<RevokeSharePlan>(`/api/shares/${encodeURIComponent(shareId)}/revoke-plan`),

  revokeShare: (
    shareId: string,
    payload: {
      mode: 'rotate' | 'skip';
      confirmSkipWarning?: boolean;
      rotations?: RevokeShareEntryRotationPayload[];
    }
  ) =>
    apiRequest<RevokeShareResult>(`/api/shares/${encodeURIComponent(shareId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  importShare: (
    shareId: string,
    payload: {
      entryId?: string;
      targetFolderId?: string;
      newFolderName?: string;
    } = {}
  ) =>
    apiRequest<ShareImportResponse>(`/api/shares/${encodeURIComponent(shareId)}/import`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  async downloadSharedAttachment(shareId: string, entryId: string, filename: string): Promise<void> {
    const headers = new Headers({ 'X-Requested-With': 'TresorRS' });
    if (sessionToken) {
      headers.set('Authorization', `Bearer ${sessionToken}`);
    }
    const res = await fetch(
      `/api/shares/${encodeURIComponent(shareId)}/entries/${encodeURIComponent(entryId)}/attachments/${encodeURIComponent(filename)}`,
      { headers, credentials: 'same-origin' }
    );
    if (!res.ok) {
      throw new Error('Freigegebener Anhang konnte nicht heruntergeladen werden');
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  // SSO Config
  getSsoConfig: () =>
    apiRequest<{
      config: SsoConfig;
      oidcClientSecretConfigured: boolean;
      oidcClientSecretSource: OidcClientSecretSource;
      oidcClientSecretStoredInDb: boolean;
      oidcClientSecretDecryptable: boolean;
      persistenceConfigured: boolean;
      redirectUri: string;
    }>('/api/sso/config'),

  updateSsoConfig: (patch: SsoConfigUpdatePayload) =>
    apiRequest<{
      config: SsoConfig;
      oidcClientSecretConfigured: boolean;
      oidcClientSecretSource: OidcClientSecretSource;
      oidcClientSecretStoredInDb: boolean;
      oidcClientSecretDecryptable: boolean;
      persistenceConfigured: boolean;
    }>('/api/sso/config', {
      method: 'PUT',
      body: JSON.stringify(patch),
    }),

  getPolicy: () => apiRequest<{ policy: VaultPolicyConfig }>('/api/system/policy'),

  updatePolicy: (patch: Partial<VaultPolicyConfig>) =>
    apiRequest<{ policy: VaultPolicyConfig }>('/api/system/policy', {
      method: 'PUT',
      body: JSON.stringify(patch),
    }),

  // Database Status & Env-Configured DB Sync (Admin)
  getDatabaseStatus: () => apiRequest<DatabaseStatusDto>('/api/database/status'),

  testDatabaseConnection: (payload: { engine: DatabaseEngine }) =>
    apiRequest<DatabaseTestResult>('/api/database/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  migrateDatabase: (payload: { targetEngine: DatabaseEngine }) =>
    apiRequest<{ report: DatabaseMigrationReport; status: DatabaseStatusDto }>('/api/database/migrate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  async downloadSqlMigration(targetEngine: DatabaseEngine): Promise<void> {
    const headers = new Headers({
      'Content-Type': 'application/json',
      'X-Requested-With': 'TresorRS',
    });
    if (sessionToken) {
      headers.set('Authorization', `Bearer ${sessionToken}`);
    }
    const res = await fetch('/api/database/export-sql', {
      method: 'POST',
      credentials: 'same-origin',
      headers,
      body: JSON.stringify({ targetEngine }),
    });
    if (!res.ok) {
      let message = 'SQL-Export fehlgeschlagen';
      try {
        const data = (await res.json()) as { error?: string };
        if (data.error) message = data.error;
      } catch {
        // ignore parse failure
      }
      throw new Error(message);
    }
    const disposition = res.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="([^"]+)"/);
    const filename = match?.[1] || `tresor-rs-migration-${targetEngine}.sql`;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  // Vault & WebDAV Object Storage (Local Filesystem <-> S3 <-> External WebDAV, Admin)
  getStorageStatus: () => apiRequest<StorageStatusDto>('/api/storage/status'),

  testStorageConnection: (payload: {
    backend: StorageBackendType;
    s3?: Partial<S3ConfigInput>;
    webdav?: Partial<WebDavStorageConfigInput>;
  }) =>
    apiRequest<StorageTestResult>('/api/storage/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateStorageConfig: (payload: {
    activeBackend?: StorageBackendType;
    s3?: Partial<S3ConfigInput>;
    webdav?: Partial<WebDavStorageConfigInput>;
    clearSecretAccessKey?: boolean;
    clearWebdavPassword?: boolean;
  }) =>
    apiRequest<StorageStatusDto>('/api/storage/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  migrateStorage: (payload: {
    targetBackend: StorageBackendType;
    s3?: Partial<S3ConfigInput>;
    webdav?: Partial<WebDavStorageConfigInput>;
    switchActive?: boolean;
    deleteSource?: boolean;
  }) =>
    apiRequest<{ report: StorageMigrationReport; status: StorageStatusDto }>('/api/storage/migrate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
};
