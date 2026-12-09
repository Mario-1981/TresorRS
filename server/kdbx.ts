import crypto from 'node:crypto';
import * as kdbxwebModule from 'kdbxweb';
import type * as KdbxTypes from 'kdbxweb';
import { argon2d, argon2id } from 'hash-wasm';
import {
  DEFAULT_SHARE_FIELDS,
  type ImportDuplicateMode,
  type ImportFolderMode,
  type ImportedEntryInput,
  type RevokeShareEntryPlanDto,
  type RevokeShareEntryRotationInput,
  type ShareFieldOptions,
  type VaultAttachmentDto,
  type VaultAutoTypeDto,
  type VaultCustomField,
  type VaultEntryDto,
  type VaultFolderDto,
  type VaultHistoryItemDto,
  type VaultImportPreviewItemDto,
  type VaultPasskeyDto,
  type VaultPayload,
  type VaultPolicyConfig,
  type VaultRecycleBinDto,
  type VaultRecycleBinFolderDto,
  type VaultSshKeyDto,
} from './types.ts';
import { buildDuplicateKey, MAX_IMPORT_ENTRIES } from './importer.ts';

const kdbxweb = ((kdbxwebModule as unknown as { default?: typeof kdbxwebModule }).default ??
  kdbxwebModule) as typeof kdbxwebModule;

let argon2Initialized = false;

export function initKdbxCrypto(): void {
  if (argon2Initialized) {
    return;
  }
  kdbxweb.CryptoEngine.setArgon2Impl(
    async (
      password: ArrayBuffer,
      salt: ArrayBuffer,
      memory: number,
      iterations: number,
      length: number,
      parallelism: number,
      type: KdbxTypes.CryptoEngine.Argon2Type,
      _version: KdbxTypes.CryptoEngine.Argon2Version
    ): Promise<ArrayBuffer> => {
      const fn = type === kdbxweb.CryptoEngine.Argon2TypeArgon2d ? argon2d : argon2id;
      const hash = await fn({
        password: new Uint8Array(password),
        salt: new Uint8Array(salt),
        parallelism,
        iterations,
        memorySize: memory,
        hashLength: length,
        outputType: 'binary',
      });
      const out = new ArrayBuffer(hash.byteLength);
      new Uint8Array(out).set(hash);
      return out;
    }
  );
  argon2Initialized = true;
}

const CORE_SHARE_FIELDS = new Set(['Title', 'UserName', 'Password', 'URL']);
const TOTP_FIELD_SET = new Set([
  'otp',
  'TOTP',
  'TimeOtp-Secret-Base32',
  'TimeOtp-Period',
  'TimeOtp-Length',
  'TimeOtp-Algorithm',
  'TOTP Seed',
  'TOTP Settings',
]);

const STANDARD_FIELDS = new Set([
  'Title',
  'UserName',
  'Password',
  'URL',
  'Notes',
  'otp',
  'TOTP',
  'TimeOtp-Secret-Base32',
  'TOTP Seed',
]);

const PASSKEY_FIELDS = {
  CREDENTIAL_ID: 'KPEX_PASSKEY_CREDENTIAL_ID',
  PRIVATE_KEY_PEM: 'KPEX_PASSKEY_PRIVATE_KEY_PEM',
  RELYING_PARTY: 'KPEX_PASSKEY_RELYING_PARTY',
  USERNAME: 'KPEX_PASSKEY_USERNAME',
  USER_HANDLE: 'KPEX_PASSKEY_USER_HANDLE',
  ORIGIN: 'KPEX_PASSKEY_ORIGIN',
  FLAG_BE: 'KPEX_PASSKEY_FLAG_BE',
  FLAG_BS: 'KPEX_PASSKEY_FLAG_BS',
} as const;

const PASSKEY_FIELD_SET = new Set<string>(Object.values(PASSKEY_FIELDS));
const KEEAGENT_SETTINGS_NAME = 'KeeAgent.settings';
const MAX_TEXT_PREVIEW_BYTES = 16 * 1024;

function readFieldString(value: KdbxTypes.KdbxEntryField | undefined): string {
  if (!value) {
    return '';
  }
  if (value instanceof kdbxweb.ProtectedValue) {
    return value.getText();
  }
  return String(value);
}

function parseTotpSecret(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return '';
  }
  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    try {
      const parsed = new URL(trimmed);
      return parsed.searchParams.get('secret') || '';
    } catch {
      return '';
    }
  }
  return trimmed.replace(/\s+/g, '').toUpperCase();
}

function formatTotpUri(secret: string, title: string, username: string): string {
  const clean = parseTotpSecret(secret);
  if (!clean) {
    return '';
  }
  const label = encodeURIComponent(`${title || 'TresorRS'}:${username || 'user'}`);
  return `otpauth://totp/${label}?secret=${encodeURIComponent(clean)}&issuer=TresorRS`;
}

export function sanitizeAttachmentName(raw: string): string {
  const base = raw
    .trim()
    .replace(/[/\\]+/g, '_')
    .replace(/\.\.+/g, '.')
    .replace(/[\x00-\x1f\x7f<>:"|?*]/g, '')
    .slice(0, 128);
  return base || 'anhang.bin';
}

function xmlEscape(val: string): string {
  return val
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function xmlUnescape(val: string): string {
  return val
    .replace(/&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&gt;/g, '>')
    .replace(/&lt;/g, '<')
    .replace(/&amp;/g, '&');
}

function sshString(data: Buffer | string): Buffer {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

function sshUint32(n: number): Buffer {
  const buf = Buffer.alloc(4);
  buf.writeUInt32BE(n >>> 0, 0);
  return buf;
}

export function computeSshFingerprint(publicKeyLine: string): string {
  const trimmed = publicKeyLine.trim();
  if (!trimmed) return '';
  const parts = trimmed.split(/\s+/);
  if (parts.length < 2) return '';
  try {
    const keyBlob = Buffer.from(parts[1], 'base64');
    if (keyBlob.length < 16) return '';
    const digest = crypto.createHash('sha256').update(keyBlob).digest('base64').replace(/=+$/, '');
    return `SHA256:${digest}`;
  } catch {
    return '';
  }
}

export function generateSshEd25519Keypair(comment = 'tresor-rs@keepassxc'): {
  privateKeyPem: string;
  publicKey: string;
  fingerprint: string;
  attachmentName: string;
} {
  const cleanComment = comment.trim().replace(/[\r\n]+/g, ' ').slice(0, 96) || 'tresor-rs@keepassxc';
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8Der = privateKey.export({ format: 'der', type: 'pkcs8' });

  // Ed25519 SPKI DER ends with 32-byte raw public key; PKCS#8 DER ends with 32-byte raw seed
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  const rawSeed = pkcs8Der.subarray(pkcs8Der.length - 32);

  const pubBlob = Buffer.concat([sshString('ssh-ed25519'), sshString(rawPub)]);
  const pubKeyLine = `ssh-ed25519 ${pubBlob.toString('base64')} ${cleanComment}`;
  const fingerprint = `SHA256:${crypto.createHash('sha256').update(pubBlob).digest('base64').replace(/=+$/, '')}`;

  // Genuine OpenSSH v1 private key format (natively supported by KeePassXC SSH Agent & ssh-add)
  const checkInt = crypto.randomBytes(4).readUInt32BE(0);
  const privCore = Buffer.concat([
    sshUint32(checkInt),
    sshUint32(checkInt),
    sshString('ssh-ed25519'),
    sshString(rawPub),
    sshString(Buffer.concat([rawSeed, rawPub])),
    sshString(cleanComment),
  ]);
  const blockSize = 8;
  const padLen = (blockSize - (privCore.length % blockSize)) % blockSize || blockSize;
  const padding = Buffer.alloc(padLen);
  for (let i = 0; i < padLen; i++) {
    padding[i] = i + 1;
  }
  const privSection = Buffer.concat([privCore, padding]);

  const opensshKey = Buffer.concat([
    Buffer.from('openssh-key-v1\0', 'ascii'),
    sshString('none'),
    sshString('none'),
    sshString(''),
    sshUint32(1),
    sshString(pubBlob),
    sshString(privSection),
  ]);

  const b64 = opensshKey.toString('base64');
  const wrapped = b64.match(/.{1,70}/g)?.join('\n') || b64;
  const privateKeyPem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrapped}\n-----END OPENSSH PRIVATE KEY-----\n`;

  return {
    privateKeyPem,
    publicKey: pubKeyLine,
    fingerprint,
    attachmentName: 'id_ed25519',
  };
}

export function generatePasskeyCredential(relyingParty: string, username: string): VaultPasskeyDto {
  const cleanRp = relyingParty
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '') || 'example.com';
  const cleanUser = username.trim() || 'user@example.com';

  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const privateKeyPem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  const credentialId = crypto.randomBytes(32).toString('base64url');
  const userHandle = crypto.randomBytes(32).toString('base64url');

  return {
    enabled: true,
    relyingParty: cleanRp,
    username: cleanUser,
    credentialId,
    userHandle,
    privateKeyPem,
    origin: `https://${cleanRp}`,
    backupEligible: true,
    backupState: true,
  };
}

interface KeeAgentSettingsData {
  allowUseOfSshKey: boolean;
  addAtOpen: boolean;
  removeAtClose: boolean;
  confirmUse: boolean;
  attachmentName: string;
}

function buildKeeAgentSettingsXml(settings: KeeAgentSettingsData): string {
  const safeName = xmlEscape(settings.attachmentName);
  return [
    '<?xml version="1.0" encoding="utf-8"?>',
    '<EntrySettings xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">',
    `  <AllowUseOfSshKey>${settings.allowUseOfSshKey ? 'true' : 'false'}</AllowUseOfSshKey>`,
    `  <AddAtDatabaseOpen>${settings.addAtOpen ? 'true' : 'false'}</AddAtDatabaseOpen>`,
    `  <RemoveAtDatabaseClose>${settings.removeAtClose ? 'true' : 'false'}</RemoveAtDatabaseClose>`,
    `  <UseConfirmConstraintWhenAdding>${settings.confirmUse ? 'true' : 'false'}</UseConfirmConstraintWhenAdding>`,
    '  <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>',
    '  <LifetimeConstraintDuration>600</LifetimeConstraintDuration>',
    '  <Location>',
    '    <SelectedType>attachment</SelectedType>',
    `    <AttachmentName>${safeName}</AttachmentName>`,
    '    <SaveAttachmentToMemory>false</SaveAttachmentToMemory>',
    '  </Location>',
    '</EntrySettings>',
    '',
  ].join('\n');
}

function parseKeeAgentSettingsXml(xmlText: string): KeeAgentSettingsData | null {
  if (!xmlText || !xmlText.includes('<')) return null;
  const readBool = (tags: string[], fallback: boolean): boolean => {
    for (const tag of tags) {
      const m = xmlText.match(new RegExp(`<${tag}>\\s*(true|false)\\s*</${tag}>`, 'i'));
      if (m) return m[1].toLowerCase() === 'true';
    }
    return fallback;
  };
  const readTag = (tag: string): string => {
    const m = xmlText.match(new RegExp(`<${tag}>([^<]*)</${tag}>`, 'i'));
    return m ? xmlUnescape(m[1].trim()) : '';
  };

  let attachmentName = readTag('AttachmentName');
  if (!attachmentName) {
    const keyPath = readTag('KeyPath');
    if (keyPath.toLowerCase().startsWith('attachment:')) {
      attachmentName = keyPath.slice('attachment:'.length).trim();
    }
  }

  return {
    allowUseOfSshKey: readBool(['AllowUseOfSshKey'], true),
    addAtOpen: readBool(['AddAtDatabaseOpen', 'AddOnOpen'], true),
    removeAtClose: readBool(['RemoveAtDatabaseClose', 'RemoveOnLock'], true),
    confirmUse: readBool(['UseConfirmConstraintWhenAdding', 'ConfirmUse'], false),
    attachmentName,
  };
}

function extractBinaryBytes(
  entryBinary: KdbxTypes.KdbxBinary | KdbxTypes.KdbxBinaryWithHash
): { bytes: Uint8Array; isProtected: boolean } {
  const raw: KdbxTypes.KdbxBinaryIn =
    entryBinary && typeof entryBinary === 'object' && 'value' in entryBinary
      ? entryBinary.value
      : entryBinary;

  if (raw instanceof kdbxweb.ProtectedValue) {
    return { bytes: raw.getBinary(), isProtected: true };
  }
  if (raw instanceof ArrayBuffer) {
    return { bytes: new Uint8Array(raw), isProtected: false };
  }
  if (ArrayBuffer.isView(raw)) {
    const view = raw as ArrayBufferView;
    return { bytes: new Uint8Array(view.buffer, view.byteOffset, view.byteLength), isProtected: false };
  }
  return { bytes: new Uint8Array(0), isProtected: false };
}

function looksLikeText(name: string, bytes: Uint8Array): boolean {
  if (bytes.byteLength > MAX_TEXT_PREVIEW_BYTES) return false;
  const lower = name.toLowerCase();
  if (
    lower.endsWith('.txt') ||
    lower.endsWith('.md') ||
    lower.endsWith('.json') ||
    lower.endsWith('.xml') ||
    lower.endsWith('.settings') ||
    lower.endsWith('.pem') ||
    lower.endsWith('.pub') ||
    lower.endsWith('.key') ||
    lower.endsWith('.conf') ||
    lower.endsWith('.cfg') ||
    lower.endsWith('.env') ||
    lower.endsWith('.yaml') ||
    lower.endsWith('.yml') ||
    lower.startsWith('id_')
  ) {
    return true;
  }
  const sampleLen = Math.min(bytes.byteLength, 512);
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    if (b === 0) return false;
  }
  return sampleLen > 0;
}

function decodeUtf8Safe(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('utf8');
}

function isSshPrivateKeyContent(name: string, text?: string): boolean {
  if (text && /-----BEGIN (OPENSSH|RSA|EC|DSA|ENCRYPTED)? ?PRIVATE KEY-----/.test(text)) {
    return true;
  }
  const lower = name.toLowerCase();
  return /^id_(ed25519|rsa|ecdsa|dsa)$/.test(lower) || lower.endsWith('.ppk');
}

function isSshPublicKeyContent(name: string, text?: string): boolean {
  if (text && /^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp\d+|sk-ssh-)\s+/.test(text.trim())) {
    return true;
  }
  return name.toLowerCase().endsWith('.pub');
}

export function validateKdbx4Magic(buffer: Uint8Array): { valid: boolean; version?: string; reason?: string } {
  if (buffer.byteLength < 12) {
    return { valid: false, reason: 'Datei zu klein für KDBX4' };
  }
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const sig1 = view.getUint32(0, true);
  const sig2 = view.getUint32(4, true);
  const minor = view.getUint16(8, true);
  const major = view.getUint16(10, true);

  if (sig1 !== 0x9aa2d903 || sig2 !== 0xb54bfb67) {
    return { valid: false, reason: 'Ungültige KeePass KDBX-Signatur' };
  }
  if (major !== 4) {
    return { valid: false, reason: `Erwartet KDBX 4.x, erhalten KDBX ${major}.${minor}` };
  }
  return { valid: true, version: `${major}.${minor}` };
}

export interface AttachmentUploadInput {
  name: string;
  bytes: Uint8Array;
  protected?: boolean;
}

export interface SshKeyUpsertInput {
  enabled: boolean;
  attachmentName?: string;
  privateKeyPem?: string;
  publicKey?: string;
  addAtOpen?: boolean;
  removeAtClose?: boolean;
  confirmUse?: boolean;
}

export interface SeedEntryInput {
  folder: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  totpSecret?: string;
  tags?: string[];
  isFavorite?: boolean;
  customFields?: VaultCustomField[];
  attachments?: AttachmentUploadInput[];
  sshKey?: SshKeyUpsertInput;
  passkey?: VaultPasskeyDto;
  expires?: boolean;
  expiryTime?: string | null;
  autoType?: Partial<VaultAutoTypeDto>;
  overrideUrl?: string;
}

async function attachBinaryToEntry(
  db: KdbxTypes.Kdbx,
  entry: KdbxTypes.KdbxEntry,
  name: string,
  bytes: Uint8Array,
  protect = false
): Promise<void> {
  const safeName = sanitizeAttachmentName(name);
  const ab = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(ab).set(bytes);
  const value = protect ? kdbxweb.ProtectedValue.fromBinary(ab) : ab;
  const added = await db.binaries.add(value);
  entry.binaries.set(safeName, added);
}

async function applyPasskeyToEntry(entry: KdbxTypes.KdbxEntry, passkey: VaultPasskeyDto | null | undefined): Promise<void> {
  for (const field of PASSKEY_FIELD_SET) {
    entry.fields.delete(field);
  }
  if (!passkey || !passkey.enabled) {
    return;
  }
  const rp = passkey.relyingParty.trim();
  const credId = passkey.credentialId.trim();
  const pem = passkey.privateKeyPem.trim();
  if (!rp && !credId && !pem) {
    return;
  }
  entry.fields.set(PASSKEY_FIELDS.RELYING_PARTY, rp);
  entry.fields.set(PASSKEY_FIELDS.USERNAME, passkey.username.trim());
  entry.fields.set(PASSKEY_FIELDS.CREDENTIAL_ID, credId);
  entry.fields.set(PASSKEY_FIELDS.USER_HANDLE, passkey.userHandle.trim());
  entry.fields.set(PASSKEY_FIELDS.PRIVATE_KEY_PEM, kdbxweb.ProtectedValue.fromString(pem));
  entry.fields.set(PASSKEY_FIELDS.FLAG_BE, passkey.backupEligible ? 'true' : 'false');
  entry.fields.set(PASSKEY_FIELDS.FLAG_BS, passkey.backupState ? 'true' : 'false');
  if (passkey.origin && passkey.origin.trim()) {
    entry.fields.set(PASSKEY_FIELDS.ORIGIN, passkey.origin.trim());
  }
}

async function applySshKeyToEntry(
  db: KdbxTypes.Kdbx,
  entry: KdbxTypes.KdbxEntry,
  sshKey: SshKeyUpsertInput | null | undefined
): Promise<void> {
  if (sshKey === undefined) return;
  if (!sshKey || !sshKey.enabled) {
    entry.binaries.delete(KEEAGENT_SETTINGS_NAME);
    return;
  }

  const keyName = sanitizeAttachmentName(sshKey.attachmentName || 'id_ed25519');
  if (sshKey.privateKeyPem && sshKey.privateKeyPem.trim()) {
    const privBytes = new Uint8Array(Buffer.from(sshKey.privateKeyPem.trim() + '\n', 'utf8'));
    await attachBinaryToEntry(db, entry, keyName, privBytes, true);
  }
  if (sshKey.publicKey && sshKey.publicKey.trim()) {
    const pubName = keyName.endsWith('.pub') ? keyName : `${keyName}.pub`;
    const pubBytes = new Uint8Array(Buffer.from(sshKey.publicKey.trim() + '\n', 'utf8'));
    await attachBinaryToEntry(db, entry, pubName, pubBytes, false);
  }

  const settingsXml = buildKeeAgentSettingsXml({
    allowUseOfSshKey: true,
    addAtOpen: sshKey.addAtOpen !== false,
    removeAtClose: sshKey.removeAtClose !== false,
    confirmUse: Boolean(sshKey.confirmUse),
    attachmentName: keyName,
  });
  await attachBinaryToEntry(
    db,
    entry,
    KEEAGENT_SETTINGS_NAME,
    new Uint8Array(Buffer.from(settingsXml, 'utf8')),
    false
  );
}

export async function createUserKdbx(
  username: string,
  displayName: string,
  kdbxPassword: string,
  seedEntries: SeedEntryInput[] = [],
  policy?: VaultPolicyConfig
): Promise<Uint8Array> {
  initKdbxCrypto();
  const credentials = new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString(kdbxPassword));
  const db = kdbxweb.Kdbx.create(credentials, `TresorRS — ${displayName}`);

  // Enforce KDBX 4.0 with Argon2id and configured cipher (AES-256-CBC or ChaCha20)
  db.setVersion(4);
  db.setKdf(kdbxweb.Consts.KdfId.Argon2id);
  if (policy?.cipher === 'chacha20') {
    db.header.dataCipherUuid = new kdbxweb.KdbxUuid(kdbxweb.Consts.CipherId.ChaCha20);
  }
  const kdfMemoryBytes =
    policy?.kdfProfile === 'high'
      ? 64 * 1024 * 1024
      : policy?.kdfProfile === 'balanced'
        ? 32 * 1024 * 1024
        : 16 * 1024 * 1024;
  const kdfIterations = policy?.kdfProfile === 'high' ? 3 : 2;
  if (db.header.kdfParameters) {
    db.header.kdfParameters.set('M', kdbxweb.VarDictionary.ValueType.UInt64, kdbxweb.Int64.from(kdfMemoryBytes));
    db.header.kdfParameters.set('I', kdbxweb.VarDictionary.ValueType.UInt64, kdbxweb.Int64.from(kdfIterations));
    db.header.kdfParameters.set('P', kdbxweb.VarDictionary.ValueType.UInt32, 1);
  }
  db.meta.name = `${displayName} (${username})`;
  db.meta.desc = 'Automatisch verwalteter KDBX4-Tresor (TresorRS WebDAV)';
  db.meta.recycleBinEnabled = true;

  const root = db.getDefaultGroup();
  const folderMap = new Map<string, KdbxTypes.KdbxGroup>();
  for (const defaultFolderName of ['Infrastruktur', 'Entwicklung', 'Finanzen', 'Persönlich']) {
    const grp = db.createGroup(root, defaultFolderName);
    folderMap.set(defaultFolderName, grp);
  }

  for (const seed of seedEntries) {
    let targetGroup = folderMap.get(seed.folder);
    if (!targetGroup) {
      targetGroup = db.createGroup(root, seed.folder);
      folderMap.set(seed.folder, targetGroup);
    }
    const entry = db.createEntry(targetGroup);
    entry.fields.set('Title', seed.title);
    entry.fields.set('UserName', seed.username);
    entry.fields.set('Password', kdbxweb.ProtectedValue.fromString(seed.password));
    entry.fields.set('URL', seed.url);
    entry.fields.set('Notes', seed.notes);
    if (seed.totpSecret) {
      entry.fields.set(
        'otp',
        kdbxweb.ProtectedValue.fromString(formatTotpUri(seed.totpSecret, seed.title, seed.username))
      );
    }
    if (seed.customFields) {
      for (const cf of seed.customFields) {
        const k = cf.key.trim();
        if (!k || STANDARD_FIELDS.has(k) || PASSKEY_FIELD_SET.has(k)) continue;
        entry.fields.set(k, cf.protected ? kdbxweb.ProtectedValue.fromString(cf.value) : cf.value);
      }
    }
    if (seed.attachments) {
      for (const att of seed.attachments) {
        await attachBinaryToEntry(db, entry, att.name, att.bytes, Boolean(att.protected));
      }
    }
    if (seed.sshKey) {
      await applySshKeyToEntry(db, entry, seed.sshKey);
    }
    if (seed.passkey) {
      await applyPasskeyToEntry(entry, seed.passkey);
    }
    if (seed.expires && seed.expiryTime) {
      const parsed = new Date(seed.expiryTime);
      if (!Number.isNaN(parsed.getTime())) {
        entry.times.expires = true;
        entry.times.expiryTime = parsed;
      }
    }
    if (seed.autoType) {
      entry.autoType.enabled = seed.autoType.enabled !== false;
      if (seed.autoType.defaultSequence) {
        entry.autoType.defaultSequence = seed.autoType.defaultSequence;
      }
      if (Array.isArray(seed.autoType.items)) {
        entry.autoType.items = seed.autoType.items;
      }
    }
    if (seed.overrideUrl) {
      entry.overrideUrl = seed.overrideUrl;
    }
    if (seed.tags && seed.tags.length > 0) {
      entry.tags = seed.tags;
    }
    if (seed.isFavorite) {
      entry.tags = Array.from(new Set([...entry.tags, 'Favorit']));
    }
  }

  const arrayBuffer = await db.save();
  return new Uint8Array(arrayBuffer);
}

export async function openKdbxBuffer(buffer: Uint8Array, kdbxPassword: string): Promise<KdbxTypes.Kdbx> {
  initKdbxCrypto();
  const credentials = new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString(kdbxPassword));
  const ab = buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength) as ArrayBuffer;
  return await kdbxweb.Kdbx.load(ab, credentials);
}

export async function serializeKdbx(db: KdbxTypes.Kdbx): Promise<Uint8Array> {
  initKdbxCrypto();
  const ab = await db.save();
  return new Uint8Array(ab);
}

export async function rotateKdbxMasterPassword(
  buffer: Uint8Array,
  currentPassword: string,
  nextPassword: string
): Promise<Uint8Array> {
  const db = await openKdbxBuffer(buffer, currentPassword);
  db.credentials = new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString(nextPassword));
  return await serializeKdbx(db);
}

function getKdfLabel(db: KdbxTypes.Kdbx): string {
  const kdfUuid = db.header.kdfParameters?.get('$UUID');
  if (kdfUuid instanceof ArrayBuffer) {
    const b64 = kdbxweb.ByteUtils.bytesToBase64(kdfUuid);
    if (b64 === kdbxweb.Consts.KdfId.Argon2id) return 'Argon2id';
    if (b64 === kdbxweb.Consts.KdfId.Argon2d) return 'Argon2d';
    if (b64 === kdbxweb.Consts.KdfId.Aes) return 'AES-KDF';
  }
  return 'Argon2id';
}

function getCipherLabel(db: KdbxTypes.Kdbx): string {
  const cipher = db.header.dataCipherUuid?.toString();
  if (cipher === kdbxweb.Consts.CipherId.ChaCha20) return 'ChaCha20';
  return 'AES-256-CBC';
}

function extractPasskey(entry: KdbxTypes.KdbxEntry): VaultPasskeyDto | null {
  const relyingParty = readFieldString(entry.fields.get(PASSKEY_FIELDS.RELYING_PARTY));
  const credentialId = readFieldString(entry.fields.get(PASSKEY_FIELDS.CREDENTIAL_ID));
  const privateKeyPem = readFieldString(entry.fields.get(PASSKEY_FIELDS.PRIVATE_KEY_PEM));
  if (!relyingParty && !credentialId && !privateKeyPem) {
    return null;
  }
  const username = readFieldString(entry.fields.get(PASSKEY_FIELDS.USERNAME));
  const userHandle = readFieldString(entry.fields.get(PASSKEY_FIELDS.USER_HANDLE));
  const origin = readFieldString(entry.fields.get(PASSKEY_FIELDS.ORIGIN)) || undefined;
  const flagBe = readFieldString(entry.fields.get(PASSKEY_FIELDS.FLAG_BE)).toLowerCase();
  const flagBs = readFieldString(entry.fields.get(PASSKEY_FIELDS.FLAG_BS)).toLowerCase();

  return {
    enabled: true,
    relyingParty,
    username,
    credentialId,
    userHandle,
    privateKeyPem,
    origin,
    backupEligible: flagBe !== 'false',
    backupState: flagBs !== 'false',
  };
}

function extractAttachmentsAndSshKey(entry: KdbxTypes.KdbxEntry): {
  attachments: VaultAttachmentDto[];
  sshKey: VaultSshKeyDto | null;
} {
  const attachments: VaultAttachmentDto[] = [];
  const textByName = new Map<string, string>();
  let keeAgent: KeeAgentSettingsData | null = null;
  let detectedPrivName = '';
  let detectedPubName = '';

  for (const [name, bin] of entry.binaries.entries()) {
    const { bytes, isProtected } = extractBinaryBytes(bin);
    let textPreview: string | undefined;
    if (looksLikeText(name, bytes)) {
      textPreview = decodeUtf8Safe(bytes);
      textByName.set(name, textPreview);
    }

    const isKeeAgent = name.toLowerCase() === KEEAGENT_SETTINGS_NAME.toLowerCase();
    const isPriv = !isKeeAgent && isSshPrivateKeyContent(name, textPreview);
    const isPub = !isKeeAgent && isSshPublicKeyContent(name, textPreview);

    if (isKeeAgent && textPreview) {
      keeAgent = parseKeeAgentSettingsXml(textPreview);
    }
    if (isPriv && !detectedPrivName) {
      detectedPrivName = name;
    }
    if (isPub && !detectedPubName) {
      detectedPubName = name;
    }

    attachments.push({
      name,
      sizeBytes: bytes.byteLength,
      isProtected,
      isSshPrivateKey: isPriv,
      isSshPublicKey: isPub,
      isKeeAgentSettings: isKeeAgent,
      textPreview: textPreview && textPreview.length <= 8192 ? textPreview : undefined,
    });
  }

  let sshKey: VaultSshKeyDto | null = null;
  if (keeAgent || detectedPrivName) {
    const privName = keeAgent?.attachmentName || detectedPrivName || 'id_ed25519';
    const pubCandidate = textByName.get(`${privName}.pub`) || (detectedPubName ? textByName.get(detectedPubName) : '') || '';
    const cleanPub = pubCandidate.trim();
    const privText = textByName.get(privName);

    sshKey = {
      enabled: keeAgent ? keeAgent.allowUseOfSshKey : true,
      attachmentName: privName,
      publicKey: cleanPub,
      fingerprint: computeSshFingerprint(cleanPub),
      addAtOpen: keeAgent ? keeAgent.addAtOpen : true,
      removeAtClose: keeAgent ? keeAgent.removeAtClose : true,
      confirmUse: keeAgent ? keeAgent.confirmUse : false,
      privateKeyPreview: privText ? privText.slice(0, 1200) : undefined,
    };
  }

  return { attachments, sshKey };
}

function buildVaultEntryDto(
  entry: KdbxTypes.KdbxEntry,
  groupId: string,
  folderName: string,
  modifiedAt: string,
  includeDeletedAt = false
): VaultEntryDto {
  const customFields: VaultCustomField[] = [];
  for (const [key, val] of entry.fields.entries()) {
    if (!STANDARD_FIELDS.has(key) && !PASSKEY_FIELD_SET.has(key)) {
      customFields.push({
        key,
        value: readFieldString(val),
        protected: val instanceof kdbxweb.ProtectedValue,
      });
    }
  }

  const rawOtp = readFieldString(
    entry.fields.get('otp') ||
      entry.fields.get('TOTP') ||
      entry.fields.get('TimeOtp-Secret-Base32') ||
      entry.fields.get('TOTP Seed')
  );
  const tags = Array.isArray(entry.tags) ? entry.tags.filter(Boolean) : [];
  const passkey = extractPasskey(entry);
  const { attachments, sshKey } = extractAttachmentsAndSshKey(entry);

  const history: VaultHistoryItemDto[] = (entry.history || [])
    .map((h, index) => {
      const hCustomFields: VaultCustomField[] = [];
      for (const [key, val] of h.fields.entries()) {
        if (!STANDARD_FIELDS.has(key) && !PASSKEY_FIELD_SET.has(key)) {
          hCustomFields.push({
            key,
            value: readFieldString(val),
            protected: val instanceof kdbxweb.ProtectedValue,
          });
        }
      }
      const hRawOtp = readFieldString(
        h.fields.get('otp') ||
          h.fields.get('TOTP') ||
          h.fields.get('TimeOtp-Secret-Base32') ||
          h.fields.get('TOTP Seed')
      );
      const hTags = Array.isArray(h.tags)
        ? h.tags.filter((t) => Boolean(t) && t !== 'Favorit')
        : [];
      const hAttachments = Array.from(h.binaries.keys()).filter(
        (name) => name !== 'KeeAgent.settings'
      );

      return {
        index,
        modifiedAt: h.times.lastModTime?.toISOString() || modifiedAt,
        title: readFieldString(h.fields.get('Title')) || 'Unbenannter Eintrag',
        username: readFieldString(h.fields.get('UserName')),
        password: readFieldString(h.fields.get('Password')),
        url: readFieldString(h.fields.get('URL')),
        notes: readFieldString(h.fields.get('Notes')),
        totpSecret: parseTotpSecret(hRawOtp),
        tags: hTags,
        customFields: hCustomFields,
        attachmentNames: hAttachments,
        expires: Boolean(h.times.expires),
        expiryTime:
          h.times.expires && h.times.expiryTime ? h.times.expiryTime.toISOString() : null,
      };
    })
    .reverse();

  const autoType: VaultAutoTypeDto = {
    enabled: entry.autoType?.enabled !== false,
    defaultSequence: entry.autoType?.defaultSequence || '',
    items: Array.isArray(entry.autoType?.items)
      ? entry.autoType.items.map((it) => ({
          window: String(it.window || ''),
          keystrokeSequence: String(it.keystrokeSequence || ''),
        }))
      : [],
  };

  const updatedAt = entry.times.lastModTime?.toISOString() || modifiedAt;
  const deletedAt = includeDeletedAt
    ? entry.times.locationChanged?.toISOString() || updatedAt
    : undefined;

  return {
    id: entry.uuid.id,
    folderId: groupId,
    folderName,
    title: readFieldString(entry.fields.get('Title')) || 'Unbenannter Eintrag',
    username: readFieldString(entry.fields.get('UserName')),
    password: readFieldString(entry.fields.get('Password')),
    url: readFieldString(entry.fields.get('URL')),
    notes: readFieldString(entry.fields.get('Notes')),
    totpSecret: parseTotpSecret(rawOtp),
    tags: tags.filter((t) => t !== 'Favorit'),
    customFields,
    attachments,
    sshKey,
    passkey,
    expires: Boolean(entry.times.expires),
    expiryTime: entry.times.expires && entry.times.expiryTime ? entry.times.expiryTime.toISOString() : null,
    autoType,
    overrideUrl: entry.overrideUrl || '',
    historyCount: entry.history?.length || 0,
    history,
    customDataCount: entry.customData ? entry.customData.size : 0,
    isFavorite: tags.includes('Favorit'),
    createdAt: entry.times.creationTime?.toISOString() || modifiedAt,
    updatedAt,
    ...(deletedAt ? { deletedAt } : {}),
  };
}

function getRecycleBinGroup(db: KdbxTypes.Kdbx): KdbxTypes.KdbxGroup | null {
  if (!db.meta.recycleBinUuid) return null;
  return db.getGroup(db.meta.recycleBinUuid) || null;
}

function isGroupInsideRecycleBin(db: KdbxTypes.Kdbx, group: KdbxTypes.KdbxGroup): boolean {
  const recycleBin = getRecycleBinGroup(db);
  if (!recycleBin) return false;
  return isGroupDescendant(recycleBin, group.uuid.id);
}

export function extractVaultData(
  db: KdbxTypes.Kdbx,
  fileSizeBytes: number,
  modifiedAt: string,
  etag: string
): VaultPayload {
  const root = db.getDefaultGroup();
  const recycleBinId = db.meta.recycleBinUuid?.id || null;
  const recycleBinGroup = getRecycleBinGroup(db);

  const folders: VaultFolderDto[] = [];
  const entries: VaultEntryDto[] = [];

  const countSubtreeEntries = (group: KdbxTypes.KdbxGroup): number => {
    let total = group.entries.length;
    for (const child of group.groups) {
      if (recycleBinId && child.uuid.id === recycleBinId) continue;
      total += countSubtreeEntries(child);
    }
    return total;
  };

  const collectGroup = (
    group: KdbxTypes.KdbxGroup,
    isRoot: boolean,
    parentId: string | null,
    depth: number,
    parentPath: string
  ) => {
    if (recycleBinId && group.uuid.id === recycleBinId) {
      return;
    }
    const groupName = group.name || 'Tresor';
    const displayFolderName = isRoot ? 'Allgemein' : groupName;
    const folderPath = isRoot
      ? 'Allgemein'
      : parentPath
        ? `${parentPath} / ${displayFolderName}`
        : displayFolderName;
    const activeChildren = group.groups.filter((c) => !recycleBinId || c.uuid.id !== recycleBinId);
    const totalEntryCount = isRoot ? group.entries.length : countSubtreeEntries(group);

    folders.push({
      id: group.uuid.id,
      parentId: isRoot ? null : parentId,
      name: displayFolderName,
      path: folderPath,
      depth,
      entryCount: group.entries.length,
      totalEntryCount,
      childFolderCount: isRoot ? 0 : activeChildren.length,
      isRoot,
    });

    for (const entry of group.entries) {
      entries.push(buildVaultEntryDto(entry, group.uuid.id, folderPath, modifiedAt, false));
    }

    for (const child of activeChildren) {
      collectGroup(
        child,
        false,
        group.uuid.id,
        isRoot ? 0 : depth + 1,
        isRoot ? '' : folderPath
      );
    }
  };

  collectGroup(root, true, null, 0, '');
  entries.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));

  // Collect real KDBX4 Recycle Bin entries & deleted subfolders
  const recycleBinEntries: VaultEntryDto[] = [];
  const recycleBinFolders: VaultRecycleBinFolderDto[] = [];

  if (recycleBinGroup) {
    for (const entry of recycleBinGroup.entries) {
      recycleBinEntries.push(
        buildVaultEntryDto(entry, recycleBinGroup.uuid.id, 'Papierkorb', modifiedAt, true)
      );
    }

    const collectRecycledSubgroup = (
      group: KdbxTypes.KdbxGroup,
      pathLabel: string
    ): number => {
      let count = 0;
      for (const entry of group.entries) {
        recycleBinEntries.push(
          buildVaultEntryDto(entry, group.uuid.id, pathLabel, modifiedAt, true)
        );
        count += 1;
      }
      for (const child of group.groups) {
        const childLabel = `${pathLabel} / ${child.name || 'Ordner'}`;
        count += collectRecycledSubgroup(child, childLabel);
      }
      return count;
    };

    for (const deletedFolder of recycleBinGroup.groups) {
      const folderName = deletedFolder.name || 'Unbenannter Ordner';
      const entryCount = collectRecycledSubgroup(deletedFolder, `Papierkorb / ${folderName}`);
      recycleBinFolders.push({
        id: deletedFolder.uuid.id,
        name: folderName,
        entryCount,
        deletedAt:
          deletedFolder.times.locationChanged?.toISOString() ||
          deletedFolder.times.lastModTime?.toISOString() ||
          modifiedAt,
      });
    }
  }

  recycleBinEntries.sort((a, b) =>
    (b.deletedAt || b.updatedAt).localeCompare(a.deletedAt || a.updatedAt)
  );
  recycleBinFolders.sort((a, b) => b.deletedAt.localeCompare(a.deletedAt));

  const emptyRecycledFolders = recycleBinFolders.filter((f) => f.entryCount === 0).length;
  const recycleBin: VaultRecycleBinDto = {
    enabled: db.meta.recycleBinEnabled !== false,
    folderId: recycleBinGroup?.uuid.id || recycleBinId,
    entries: recycleBinEntries,
    folders: recycleBinFolders,
    itemCount: recycleBinEntries.length + emptyRecycledFolders,
  };

  return {
    meta: {
      formatVersion: `${db.header.versionMajor}.${db.header.versionMinor}`,
      kdf: getKdfLabel(db),
      cipher: getCipherLabel(db),
      compression: db.header.compression === kdbxweb.Consts.CompressionAlgorithm.GZip ? 'GZip' : 'Keine',
      fileSizeBytes,
      etag,
      modifiedAt,
      entryCount: entries.length,
      folderCount: folders.length,
    },
    folders,
    entries,
    recycleBin,
  };
}

function findGroupById(root: KdbxTypes.KdbxGroup, folderId: string): KdbxTypes.KdbxGroup | null {
  if (root.uuid.id === folderId) {
    return root;
  }
  for (const child of root.groups) {
    const match = findGroupById(child, folderId);
    if (match) {
      return match;
    }
  }
  return null;
}

function findEntryWithGroup(
  root: KdbxTypes.KdbxGroup,
  entryId: string
): { entry: KdbxTypes.KdbxEntry; group: KdbxTypes.KdbxGroup } | null {
  for (const entry of root.entries) {
    if (entry.uuid.id === entryId) {
      return { entry, group: root };
    }
  }
  for (const child of root.groups) {
    const match = findEntryWithGroup(child, entryId);
    if (match) {
      return match;
    }
  }
  return null;
}

export interface UpsertEntryInput {
  id?: string;
  folderId?: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  totpSecret?: string;
  tags?: string[];
  customFields?: VaultCustomField[];
  passkey?: VaultPasskeyDto | null;
  sshKey?: SshKeyUpsertInput | null;
  newAttachments?: AttachmentUploadInput[];
  removeAttachmentNames?: string[];
  expires?: boolean;
  expiryTime?: string | null;
  autoType?: VaultAutoTypeDto;
  overrideUrl?: string;
  isFavorite?: boolean;
}

export async function upsertKdbxEntry(db: KdbxTypes.Kdbx, input: UpsertEntryInput): Promise<string> {
  const root = db.getDefaultGroup();
  const candidateGroup = input.folderId ? findGroupById(root, input.folderId) : null;
  const targetGroup =
    candidateGroup && !isGroupInsideRecycleBin(db, candidateGroup) ? candidateGroup : root;

  let entry: KdbxTypes.KdbxEntry;
  if (input.id) {
    const found = findEntryWithGroup(root, input.id);
    if (!found) {
      throw new Error('Eintrag nicht gefunden');
    }
    if (isGroupInsideRecycleBin(db, found.group)) {
      throw new Error('Einträge im Papierkorb müssen zuerst wiederhergestellt werden');
    }
    entry = found.entry;
    entry.pushHistory();
    if (found.group.uuid.id !== targetGroup.uuid.id) {
      db.move(entry, targetGroup);
    }
  } else {
    entry = db.createEntry(targetGroup);
  }

  entry.fields.set('Title', input.title.trim());
  entry.fields.set('UserName', input.username.trim());
  entry.fields.set('Password', kdbxweb.ProtectedValue.fromString(input.password));
  entry.fields.set('URL', input.url.trim());
  entry.fields.set('Notes', input.notes);

  if (input.totpSecret && input.totpSecret.trim()) {
    entry.fields.set(
      'otp',
      kdbxweb.ProtectedValue.fromString(formatTotpUri(input.totpSecret, input.title, input.username))
    );
  } else {
    entry.fields.delete('otp');
    entry.fields.delete('TOTP');
    entry.fields.delete('TimeOtp-Secret-Base32');
    entry.fields.delete('TOTP Seed');
  }

  // Clear old custom fields (preserving KPEX_PASSKEY_* for dedicated handler)
  for (const key of Array.from(entry.fields.keys())) {
    if (!STANDARD_FIELDS.has(key) && !PASSKEY_FIELD_SET.has(key)) {
      entry.fields.delete(key);
    }
  }
  if (input.customFields) {
    for (const cf of input.customFields) {
      const k = cf.key.trim();
      if (!k || STANDARD_FIELDS.has(k) || PASSKEY_FIELD_SET.has(k)) continue;
      entry.fields.set(k, cf.protected ? kdbxweb.ProtectedValue.fromString(cf.value) : cf.value);
    }
  }

  if (input.passkey !== undefined) {
    await applyPasskeyToEntry(entry, input.passkey);
  }

  if (Array.isArray(input.removeAttachmentNames)) {
    for (const name of input.removeAttachmentNames) {
      entry.binaries.delete(name);
    }
  }

  if (Array.isArray(input.newAttachments)) {
    for (const att of input.newAttachments) {
      await attachBinaryToEntry(db, entry, att.name, att.bytes, Boolean(att.protected));
    }
  }

  if (input.sshKey !== undefined) {
    await applySshKeyToEntry(db, entry, input.sshKey);
  }

  if (typeof input.expires === 'boolean') {
    entry.times.expires = input.expires;
    if (input.expires && input.expiryTime) {
      const parsed = new Date(input.expiryTime);
      if (!Number.isNaN(parsed.getTime())) {
        entry.times.expiryTime = parsed;
      }
    } else if (!input.expires) {
      entry.times.expiryTime = undefined;
    }
  }

  if (input.autoType) {
    entry.autoType.enabled = Boolean(input.autoType.enabled);
    entry.autoType.defaultSequence = input.autoType.defaultSequence?.trim() || undefined;
    entry.autoType.items = Array.isArray(input.autoType.items)
      ? input.autoType.items
          .filter((it) => it.window.trim() || it.keystrokeSequence.trim())
          .map((it) => ({
            window: it.window.trim(),
            keystrokeSequence: it.keystrokeSequence.trim(),
          }))
      : [];
  }

  if (typeof input.overrideUrl === 'string') {
    entry.overrideUrl = input.overrideUrl.trim() || undefined;
  }

  const cleanTags = (input.tags || []).map((t) => t.trim()).filter((t) => t && t !== 'Favorit');
  if (input.isFavorite) {
    cleanTags.push('Favorit');
  }
  entry.tags = Array.from(new Set(cleanTags));
  entry.times.update();

  return entry.uuid.id;
}

export async function addKdbxAttachment(
  db: KdbxTypes.Kdbx,
  entryId: string,
  filename: string,
  bytes: Uint8Array,
  protect = false
): Promise<string> {
  const found = findEntryWithGroup(db.getDefaultGroup(), entryId);
  if (!found) {
    throw new Error('Eintrag nicht gefunden');
  }
  const safeName = sanitizeAttachmentName(filename);
  await attachBinaryToEntry(db, found.entry, safeName, bytes, protect);
  found.entry.times.update();
  return safeName;
}

export function removeKdbxAttachment(db: KdbxTypes.Kdbx, entryId: string, filename: string): boolean {
  const found = findEntryWithGroup(db.getDefaultGroup(), entryId);
  if (!found) {
    return false;
  }
  const deleted = found.entry.binaries.delete(filename);
  if (deleted) {
    found.entry.times.update();
  }
  return deleted;
}

export function readKdbxAttachmentBytes(
  db: KdbxTypes.Kdbx,
  entryId: string,
  filename: string
): { bytes: Uint8Array; name: string } | null {
  const found = findEntryWithGroup(db.getDefaultGroup(), entryId);
  if (!found) {
    return null;
  }
  const bin = found.entry.binaries.get(filename);
  if (!bin) {
    return null;
  }
  const { bytes } = extractBinaryBytes(bin);
  return { bytes, name: filename };
}

export function deleteKdbxEntry(
  db: KdbxTypes.Kdbx,
  entryId: string,
  options?: { permanent?: boolean }
): { deleted: boolean; permanent: boolean } {
  const root = db.getDefaultGroup();
  const found = findEntryWithGroup(root, entryId);
  if (!found) {
    return { deleted: false, permanent: false };
  }

  const alreadyInRecycleBin = isGroupInsideRecycleBin(db, found.group);
  if (options?.permanent || alreadyInRecycleBin || db.meta.recycleBinEnabled === false) {
    db.move(found.entry, null);
    return { deleted: true, permanent: true };
  }

  db.createRecycleBin();
  db.remove(found.entry);
  return { deleted: true, permanent: false };
}

export function restoreKdbxEntryHistory(
  db: KdbxTypes.Kdbx,
  entryId: string,
  historyIndex: number
): boolean {
  if (!Number.isInteger(historyIndex) || historyIndex < 0) {
    throw new Error('Ungültiger Verlaufsindex');
  }
  const root = db.getDefaultGroup();
  const found = findEntryWithGroup(root, entryId);
  if (!found) {
    return false;
  }
  if (isGroupInsideRecycleBin(db, found.group)) {
    throw new Error('Einträge im Papierkorb müssen zuerst wiederhergestellt werden');
  }
  const entry = found.entry;
  if (historyIndex >= entry.history.length) {
    return false;
  }

  const snapshot = entry.history[historyIndex];
  // Archive current version first (KeePassXC behavior) so nothing is lost
  entry.pushHistory();
  entry.copyFrom(snapshot);
  entry.times.update();
  return true;
}

export function deleteKdbxEntryHistoryItem(
  db: KdbxTypes.Kdbx,
  entryId: string,
  historyIndex: number
): boolean {
  if (!Number.isInteger(historyIndex) || historyIndex < 0) {
    throw new Error('Ungültiger Verlaufsindex');
  }
  const root = db.getDefaultGroup();
  const found = findEntryWithGroup(root, entryId);
  if (!found) {
    return false;
  }
  if (isGroupInsideRecycleBin(db, found.group)) {
    throw new Error('Einträge im Papierkorb müssen zuerst wiederhergestellt werden');
  }
  const entry = found.entry;
  if (historyIndex >= entry.history.length) {
    return false;
  }

  entry.removeHistory(historyIndex, 1);
  entry.times.update();
  return true;
}

export function clearKdbxEntryHistory(
  db: KdbxTypes.Kdbx,
  entryId: string
): { cleared: boolean; removedCount: number } {
  const root = db.getDefaultGroup();
  const found = findEntryWithGroup(root, entryId);
  if (!found) {
    return { cleared: false, removedCount: 0 };
  }
  if (isGroupInsideRecycleBin(db, found.group)) {
    throw new Error('Einträge im Papierkorb müssen zuerst wiederhergestellt werden');
  }
  const entry = found.entry;
  const removedCount = entry.history.length;
  if (removedCount > 0) {
    entry.removeHistory(0, removedCount);
    entry.times.update();
  }
  return { cleared: true, removedCount };
}

export function restoreKdbxEntry(
  db: KdbxTypes.Kdbx,
  entryId: string,
  targetFolderId?: string
): { restored: boolean; targetFolderId: string } {
  const recycleBin = getRecycleBinGroup(db);
  if (!recycleBin) {
    return { restored: false, targetFolderId: '' };
  }
  const found = findEntryWithGroup(recycleBin, entryId);
  if (!found) {
    return { restored: false, targetFolderId: '' };
  }

  const root = db.getDefaultGroup();
  let targetGroup: KdbxTypes.KdbxGroup = root;
  if (targetFolderId && targetFolderId.trim()) {
    const candidate = findGroupById(root, targetFolderId.trim());
    if (!candidate || isGroupInsideRecycleBin(db, candidate)) {
      throw new Error('Ungültiger Zielordner für die Wiederherstellung');
    }
    targetGroup = candidate;
  }

  db.move(found.entry, targetGroup);
  return { restored: true, targetFolderId: targetGroup.uuid.id };
}

export function restoreKdbxFolder(
  db: KdbxTypes.Kdbx,
  folderId: string
): { restored: boolean; folderName: string } {
  const recycleBin = getRecycleBinGroup(db);
  if (!recycleBin) {
    return { restored: false, folderName: '' };
  }
  const group = recycleBin.groups.find((g) => g.uuid.id === folderId);
  if (!group) {
    return { restored: false, folderName: '' };
  }

  const root = db.getDefaultGroup();
  const recycleBinId = recycleBin.uuid.id;
  const activeNames = new Set<string>();
  const collectActiveNames = (g: KdbxTypes.KdbxGroup, isRoot: boolean) => {
    if (g.uuid.id === recycleBinId) return;
    if (!isRoot && g.name) {
      activeNames.add(g.name.trim().toLowerCase());
    }
    for (const child of g.groups) {
      collectActiveNames(child, false);
    }
  };
  collectActiveNames(root, true);

  const baseName = (group.name || 'Ordner').trim() || 'Ordner';
  let finalName = baseName;
  if (activeNames.has(finalName.toLowerCase())) {
    finalName = `${baseName} (wiederhergestellt)`;
    let suffix = 2;
    while (activeNames.has(finalName.toLowerCase())) {
      finalName = `${baseName} (wiederhergestellt ${suffix})`;
      suffix += 1;
    }
    group.name = finalName;
    group.times.update();
  }

  db.move(group, root);
  return { restored: true, folderName: finalName };
}

export function deleteKdbxRecycledFolder(db: KdbxTypes.Kdbx, folderId: string): boolean {
  const recycleBin = getRecycleBinGroup(db);
  if (!recycleBin) {
    return false;
  }
  const group = recycleBin.groups.find((g) => g.uuid.id === folderId);
  if (!group) {
    return false;
  }
  db.move(group, null);
  return true;
}

export function emptyKdbxRecycleBin(db: KdbxTypes.Kdbx): {
  deletedEntries: number;
  deletedFolders: number;
} {
  const recycleBin = getRecycleBinGroup(db);
  if (!recycleBin) {
    return { deletedEntries: 0, deletedFolders: 0 };
  }

  const nestedEntries: KdbxTypes.KdbxEntry[] = [];
  collectGroupEntriesRecursive(recycleBin, nestedEntries);
  const deletedEntries = nestedEntries.length;
  const deletedFolders = recycleBin.groups.length;

  for (const entry of [...recycleBin.entries]) {
    db.move(entry, null);
  }
  for (const group of [...recycleBin.groups]) {
    db.move(group, null);
  }

  return { deletedEntries, deletedFolders };
}

function hasSiblingWithName(
  parent: KdbxTypes.KdbxGroup,
  name: string,
  excludeFolderId?: string,
  recycleBinId?: string
): boolean {
  const lower = name.trim().toLowerCase();
  return parent.groups.some((child) => {
    if (recycleBinId && child.uuid.id === recycleBinId) return false;
    if (excludeFolderId && child.uuid.id === excludeFolderId) return false;
    return (child.name || '').trim().toLowerCase() === lower;
  });
}

export function createKdbxFolder(
  db: KdbxTypes.Kdbx,
  name: string,
  parentFolderId?: string | null
): string {
  const root = db.getDefaultGroup();
  const recycleBinId = db.meta.recycleBinUuid?.id;
  const trimmed = name.trim();
  if (!trimmed || trimmed.length > 64) {
    throw new Error('Ordnername muss zwischen 1 und 64 Zeichen lang sein');
  }

  let parentGroup: KdbxTypes.KdbxGroup = root;
  if (parentFolderId && parentFolderId.trim()) {
    const candidate = findGroupById(root, parentFolderId.trim());
    if (!candidate || isGroupInsideRecycleBin(db, candidate)) {
      throw new Error('Übergeordneter Ordner wurde nicht gefunden');
    }
    parentGroup = candidate;
  }

  if (hasSiblingWithName(parentGroup, trimmed, undefined, recycleBinId)) {
    throw new Error(`Ein Ordner mit dem Namen „${trimmed}“ existiert auf dieser Ebene bereits`);
  }

  const group = db.createGroup(parentGroup, trimmed);
  return group.uuid.id;
}

function isGroupDescendant(parent: KdbxTypes.KdbxGroup, candidateId: string): boolean {
  if (parent.uuid.id === candidateId) return true;
  for (const child of parent.groups) {
    if (isGroupDescendant(child, candidateId)) return true;
  }
  return false;
}

function collectGroupEntriesRecursive(group: KdbxTypes.KdbxGroup, out: KdbxTypes.KdbxEntry[]): void {
  for (const entry of group.entries) {
    out.push(entry);
  }
  for (const child of group.groups) {
    collectGroupEntriesRecursive(child, out);
  }
}

export function updateKdbxFolder(
  db: KdbxTypes.Kdbx,
  folderId: string,
  input: { name?: string; parentFolderId?: string | null }
): { updated: boolean; name: string; parentId: string } {
  const root = db.getDefaultGroup();
  const recycleBinId = db.meta.recycleBinUuid?.id;
  if (root.uuid.id === folderId || (recycleBinId && recycleBinId === folderId)) {
    return { updated: false, name: '', parentId: '' };
  }
  const group = findGroupById(root, folderId);
  if (!group || isGroupInsideRecycleBin(db, group)) {
    return { updated: false, name: '', parentId: '' };
  }

  const nextName =
    input.name !== undefined ? input.name.trim() : (group.name || '').trim();
  if (!nextName || nextName.length > 64) {
    throw new Error('Ordnername muss zwischen 1 und 64 Zeichen lang sein');
  }

  let targetParent: KdbxTypes.KdbxGroup = group.parentGroup || root;
  if (input.parentFolderId !== undefined) {
    if (input.parentFolderId === null || input.parentFolderId === '') {
      targetParent = root;
    } else {
      const candidate = findGroupById(root, input.parentFolderId.trim());
      if (!candidate || isGroupInsideRecycleBin(db, candidate)) {
        throw new Error('Ziel-Überordner wurde nicht gefunden');
      }
      if (isGroupDescendant(group, candidate.uuid.id)) {
        throw new Error(
          'Ein Ordner kann nicht in sich selbst oder einen eigenen Unterordner verschoben werden'
        );
      }
      targetParent = candidate;
    }
  }

  if (hasSiblingWithName(targetParent, nextName, folderId, recycleBinId)) {
    throw new Error(`Ein Ordner mit dem Namen „${nextName}“ existiert auf dieser Ebene bereits`);
  }

  if (group.parentGroup?.uuid.id !== targetParent.uuid.id) {
    db.move(group, targetParent);
  }
  group.name = nextName;
  group.times.update();
  return { updated: true, name: nextName, parentId: targetParent.uuid.id };
}

export function renameKdbxFolder(db: KdbxTypes.Kdbx, folderId: string, newName: string): boolean {
  return updateKdbxFolder(db, folderId, { name: newName }).updated;
}

export function deleteKdbxFolder(
  db: KdbxTypes.Kdbx,
  folderId: string,
  moveToFolderId?: string
): { deleted: boolean; movedCount: number } {
  const root = db.getDefaultGroup();
  const recycleBinId = db.meta.recycleBinUuid?.id;
  if (root.uuid.id === folderId || (recycleBinId && recycleBinId === folderId)) {
    return { deleted: false, movedCount: 0 };
  }
  const group = findGroupById(root, folderId);
  if (!group || isGroupInsideRecycleBin(db, group)) {
    return { deleted: false, movedCount: 0 };
  }

  let movedCount = 0;
  if (moveToFolderId && moveToFolderId.trim()) {
    const targetId = moveToFolderId.trim();
    if (recycleBinId && targetId === recycleBinId) {
      throw new Error('Ungültiger Zielordner');
    }
    if (isGroupDescendant(group, targetId)) {
      throw new Error('Einträge können nicht in den zu löschenden Ordner selbst verschoben werden');
    }
    const targetGroup = findGroupById(root, targetId);
    if (!targetGroup || isGroupInsideRecycleBin(db, targetGroup)) {
      throw new Error('Zielordner zum Verschieben der Einträge wurde nicht gefunden');
    }
    const entriesToMove: KdbxTypes.KdbxEntry[] = [];
    collectGroupEntriesRecursive(group, entriesToMove);
    for (const entry of entriesToMove) {
      db.move(entry, targetGroup);
      movedCount += 1;
    }
  }

  if (db.meta.recycleBinEnabled !== false) {
    db.createRecycleBin();
  }
  db.remove(group);
  return { deleted: true, movedCount };
}

export function filterVaultEntryByShareFields(
  entry: VaultEntryDto,
  sharedFields: ShareFieldOptions
): VaultEntryDto {
  const customFields = sharedFields.includeCustomFields
    ? sharedFields.selectedCustomFieldKeys !== undefined
      ? entry.customFields.filter((cf) => sharedFields.selectedCustomFieldKeys!.includes(cf.key))
      : entry.customFields
    : [];

  const attachments = entry.attachments.filter((att) => {
    if (att.isKeeAgentSettings) return false;
    if (att.isSshPrivateKey || att.isSshPublicKey) {
      return Boolean(sharedFields.includeSshKey);
    }
    if (!sharedFields.includeAttachments) return false;
    if (sharedFields.selectedAttachmentNames !== undefined) {
      return sharedFields.selectedAttachmentNames.includes(att.name);
    }
    return true;
  });

  return {
    id: entry.id,
    folderId: entry.folderId,
    folderName: entry.folderName,
    title: entry.title,
    username: entry.username,
    password: entry.password,
    url: entry.url,
    notes: sharedFields.includeNotes ? entry.notes : '',
    totpSecret: sharedFields.includeTotp ? entry.totpSecret : '',
    tags: sharedFields.includeMeta ? entry.tags : [],
    customFields,
    attachments,
    sshKey: sharedFields.includeSshKey ? entry.sshKey : null,
    passkey: sharedFields.includePasskey ? entry.passkey : null,
    expires: sharedFields.includeMeta ? entry.expires : false,
    expiryTime: sharedFields.includeMeta ? entry.expiryTime : null,
    autoType: sharedFields.includeMeta
      ? entry.autoType
      : { enabled: false, defaultSequence: '', items: [] },
    overrideUrl: sharedFields.includeMeta ? entry.overrideUrl : '',
    historyCount: 0,
    history: [],
    customDataCount: sharedFields.includeMeta ? entry.customDataCount : 0,
    isFavorite: false,
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt,
  };
}

export function isAttachmentAllowedByShareFields(
  unfilteredEntry: VaultEntryDto,
  filename: string,
  sharedFields: ShareFieldOptions
): boolean {
  const att = unfilteredEntry.attachments.find((a) => a.name === filename);
  if (!att) return false;
  if (att.isKeeAgentSettings) return false;
  if (att.isSshPrivateKey || att.isSshPublicKey) {
    return Boolean(sharedFields.includeSshKey);
  }
  if (!sharedFields.includeAttachments) return false;
  if (sharedFields.selectedAttachmentNames !== undefined) {
    return sharedFields.selectedAttachmentNames.includes(att.name);
  }
  return true;
}

export function resolveKdbxShareSource(
  db: KdbxTypes.Kdbx,
  itemType: 'entry' | 'folder',
  sourceItemId: string,
  sharedFields?: ShareFieldOptions
): { label: string; entries: VaultEntryDto[]; unfilteredEntries: VaultEntryDto[] } | null {
  const payload = extractVaultData(db, 0, new Date().toISOString(), '');
  if (itemType === 'entry') {
    const entry = payload.entries.find((e) => e.id === sourceItemId);
    if (!entry) return null;
    return {
      label: entry.title || 'Unbenannter Eintrag',
      entries: sharedFields ? [filterVaultEntryByShareFields(entry, sharedFields)] : [entry],
      unfilteredEntries: [entry],
    };
  }
  const folder = payload.folders.find((f) => f.id === sourceItemId);
  if (!folder) return null;
  const includedIds = new Set<string>([sourceItemId]);
  if (!folder.isRoot) {
    let added = true;
    while (added) {
      added = false;
      for (const candidate of payload.folders) {
        if (!includedIds.has(candidate.id) && candidate.parentId && includedIds.has(candidate.parentId)) {
          includedIds.add(candidate.id);
          added = true;
        }
      }
    }
  }
  const folderEntries = payload.entries.filter((e) => includedIds.has(e.folderId));
  return {
    label: folder.path || folder.name || 'Freigegebener Ordner',
    entries: sharedFields
      ? folderEntries.map((e) => filterVaultEntryByShareFields(e, sharedFields))
      : folderEntries,
    unfilteredEntries: folderEntries,
  };
}

export async function cloneKdbxEntriesIntoTarget(
  sourceDb: KdbxTypes.Kdbx,
  sourceEntryIds: string[],
  targetDb: KdbxTypes.Kdbx,
  options: { targetFolderId?: string; newFolderName?: string; sharedFields?: ShareFieldOptions }
): Promise<{ importedEntryIds: string[]; targetFolderId: string; targetFolderName: string }> {
  const fieldsPolicy = options.sharedFields ?? DEFAULT_SHARE_FIELDS;
  const targetRoot = targetDb.getDefaultGroup();
  let targetGroup: KdbxTypes.KdbxGroup | undefined;

  if (options.targetFolderId) {
    targetGroup = findGroupById(targetRoot, options.targetFolderId) ?? undefined;
  }
  if (!targetGroup && options.newFolderName?.trim()) {
    const wanted = options.newFolderName.trim();
    targetGroup = targetRoot.groups.find((g) => (g.name || '').toLowerCase() === wanted.toLowerCase());
    if (!targetGroup) {
      targetGroup = targetDb.createGroup(targetRoot, wanted);
    }
  }
  if (!targetGroup) {
    targetGroup =
      targetRoot.groups.find((g) => (g.name || '').toLowerCase() === 'freigaben-import') ||
      targetDb.createGroup(targetRoot, 'Freigaben-Import');
  }

  const sourcePayload = extractVaultData(sourceDb, 0, new Date().toISOString(), '');
  const sourceDtoById = new Map(sourcePayload.entries.map((e) => [e.id, e]));

  const importedEntryIds: string[] = [];
  const sourceRoot = sourceDb.getDefaultGroup();

  for (const sourceId of sourceEntryIds) {
    const found = findEntryWithGroup(sourceRoot, sourceId);
    if (!found) continue;
    const src = found.entry;
    const srcDto = sourceDtoById.get(sourceId);
    const copy = targetDb.createEntry(targetGroup);

    // Clone ONLY fields permitted by the granular ShareFieldOptions policy
    for (const [key, val] of src.fields.entries()) {
      let allowed = false;
      if (CORE_SHARE_FIELDS.has(key)) {
        allowed = true;
      } else if (key === 'Notes') {
        allowed = fieldsPolicy.includeNotes;
      } else if (TOTP_FIELD_SET.has(key)) {
        allowed = fieldsPolicy.includeTotp;
      } else if (PASSKEY_FIELD_SET.has(key)) {
        allowed = fieldsPolicy.includePasskey;
      } else {
        allowed =
          fieldsPolicy.includeCustomFields &&
          (fieldsPolicy.selectedCustomFieldKeys === undefined ||
            fieldsPolicy.selectedCustomFieldKeys.includes(key));
      }
      if (!allowed) continue;

      if (val instanceof kdbxweb.ProtectedValue) {
        copy.fields.set(key, kdbxweb.ProtectedValue.fromString(val.getText()));
      } else {
        copy.fields.set(key, String(val));
      }
    }

    // Clone ONLY binary attachments permitted by includeAttachments / includeSshKey
    const attMetaByName = new Map((srcDto?.attachments || []).map((a) => [a.name, a]));
    for (const [binName, binVal] of src.binaries.entries()) {
      const meta = attMetaByName.get(binName);
      const isSshRelated =
        binName === KEEAGENT_SETTINGS_NAME ||
        Boolean(meta?.isKeeAgentSettings || meta?.isSshPrivateKey || meta?.isSshPublicKey);

      let allowed = false;
      if (isSshRelated) {
        allowed = fieldsPolicy.includeSshKey;
      } else {
        allowed =
          fieldsPolicy.includeAttachments &&
          (fieldsPolicy.selectedAttachmentNames === undefined ||
            fieldsPolicy.selectedAttachmentNames.includes(binName));
      }
      if (!allowed) continue;

      const { bytes, isProtected } = extractBinaryBytes(binVal);
      if (bytes.byteLength > 0) {
        await attachBinaryToEntry(targetDb, copy, binName, new Uint8Array(bytes), isProtected);
      }
    }

    // Clone tags, expiry, autoType, overrideUrl, customData ONLY if includeMeta is enabled
    if (fieldsPolicy.includeMeta) {
      copy.tags = [...src.tags];
      copy.times.expires = Boolean(src.times.expires);
      copy.times.expiryTime = src.times.expiryTime ? new Date(src.times.expiryTime.getTime()) : undefined;
      copy.autoType.enabled = Boolean(src.autoType.enabled);
      copy.autoType.defaultSequence = src.autoType.defaultSequence;
      copy.autoType.items = (src.autoType.items || []).map((it) => ({
        window: it.window,
        keystrokeSequence: it.keystrokeSequence,
      }));
      copy.overrideUrl = src.overrideUrl;
      if (src.customData && copy.customData) {
        for (const [k, v] of src.customData.entries()) {
          copy.customData.set(k, { value: v.value, lastModified: v.lastModified });
        }
      }
    } else {
      copy.tags = [];
      copy.times.expires = false;
      copy.times.expiryTime = undefined;
      copy.autoType.enabled = true;
      copy.autoType.defaultSequence = undefined;
      copy.autoType.items = [];
      copy.overrideUrl = undefined;
    }

    copy.times.update();
    importedEntryIds.push(copy.uuid.id);
  }

  return {
    importedEntryIds,
    targetFolderId: targetGroup.uuid.id,
    targetFolderName: targetGroup.name || 'Freigaben-Import',
  };
}

// ============================================================================
// Multi-Format & External KeePass (.kdbx 3.1 / 4.x) Import Helpers
// ============================================================================

const FORBIDDEN_CUSTOM_FIELD_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function validateKdbxAnyMagic(buffer: Uint8Array): boolean {
  // KDBX 3.x and 4.x share the 8-byte signature 03 D9 A2 9A 67 FB 4B B5
  return (
    buffer.byteLength >= 32 &&
    buffer[0] === 0x03 &&
    buffer[1] === 0xd9 &&
    buffer[2] === 0xa2 &&
    buffer[3] === 0x9a &&
    buffer[4] === 0x67 &&
    buffer[5] === 0xfb &&
    buffer[6] === 0x4b &&
    buffer[7] === 0xb5
  );
}

export async function openExternalKdbxBuffer(
  buffer: Uint8Array,
  password: string,
  keyFileBytes?: Uint8Array
): Promise<KdbxTypes.Kdbx> {
  if (!validateKdbxAnyMagic(buffer)) {
    throw new Error('Die hochgeladene Datei ist keine gültige KeePass-KDBX-Datenbank (KDBX 3.1 / 4.x).');
  }
  initKdbxCrypto();
  const ab = buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength) as ArrayBuffer;
  const keyFileAb =
    keyFileBytes && keyFileBytes.byteLength > 0
      ? (keyFileBytes.buffer.slice(
          keyFileBytes.byteOffset,
          keyFileBytes.byteOffset + keyFileBytes.byteLength
        ) as ArrayBuffer)
      : undefined;

  const protectedPwd =
    password.length > 0
      ? kdbxweb.ProtectedValue.fromString(password)
      : keyFileAb
        ? null
        : kdbxweb.ProtectedValue.fromString('');

  const credentials = new kdbxweb.Credentials(protectedPwd, keyFileAb);
  try {
    return await kdbxweb.Kdbx.load(ab, credentials);
  } catch {
    throw new Error(
      'KDBX-Datei konnte nicht entschlüsselt werden — bitte Master-Passwort oder Schlüsseldatei (.key/.keyx) prüfen.'
    );
  }
}

export interface ExtractedExternalKdbxSummary {
  formatVersion: string;
  entries: Array<{
    entry: KdbxTypes.KdbxEntry;
    folderPath: string;
    title: string;
    username: string;
    url: string;
    hasPassword: boolean;
    hasTotp: boolean;
    customFieldCount: number;
    attachmentCount: number;
    hasSshKey: boolean;
    hasPasskey: boolean;
  }>;
  skippedRecycleBin: number;
  warnings: string[];
}

export function extractExternalKdbxSummary(sourceDb: KdbxTypes.Kdbx): ExtractedExternalKdbxSummary {
  const root = sourceDb.getDefaultGroup();
  const recycleBinId = sourceDb.meta.recycleBinUuid?.id;
  const warnings: string[] = [];
  let skippedRecycleBin = 0;

  const entries: ExtractedExternalKdbxSummary['entries'] = [];

  const countGroupEntries = (g: KdbxTypes.KdbxGroup): number => {
    let total = g.entries.length;
    for (const child of g.groups) {
      total += countGroupEntries(child);
    }
    return total;
  };

  const walk = (group: KdbxTypes.KdbxGroup, pathParts: string[], isRoot: boolean) => {
    if (recycleBinId && group.uuid.id === recycleBinId) {
      skippedRecycleBin += countGroupEntries(group);
      return;
    }

    const currentParts = isRoot
      ? []
      : [...pathParts, (group.name || 'Importiert').trim() || 'Importiert'];
    const folderPath = currentParts.length > 0 ? currentParts.join(' / ').slice(0, 120) : 'KeePass-Import';

    for (const entry of group.entries) {
      if (entries.length >= MAX_IMPORT_ENTRIES) {
        if (!warnings.some((w) => w.includes('Maximal'))) {
          warnings.push(
            `Maximal ${MAX_IMPORT_ENTRIES} Einträge pro Import unterstützt — restliche Einträge wurden ausgelassen.`
          );
        }
        return;
      }

      const title = readFieldString(entry.fields.get('Title')) || 'Unbenannter Eintrag';
      const username = readFieldString(entry.fields.get('UserName'));
      const password = readFieldString(entry.fields.get('Password'));
      const url = readFieldString(entry.fields.get('URL'));
      const rawOtp = readFieldString(
        entry.fields.get('otp') ||
          entry.fields.get('TOTP') ||
          entry.fields.get('TimeOtp-Secret-Base32') ||
          entry.fields.get('TOTP Seed')
      );

      let customFieldCount = 0;
      for (const key of entry.fields.keys()) {
        if (!STANDARD_FIELDS.has(key) && !PASSKEY_FIELD_SET.has(key)) {
          customFieldCount++;
        }
      }

      const passkey = extractPasskey(entry);
      const { attachments, sshKey } = extractAttachmentsAndSshKey(entry);
      const userAttachmentCount = attachments.filter(
        (a) => !a.isKeeAgentSettings && !a.isSshPrivateKey && !a.isSshPublicKey
      ).length;

      entries.push({
        entry,
        folderPath,
        title,
        username,
        url,
        hasPassword: password.length > 0,
        hasTotp: parseTotpSecret(rawOtp).length > 0,
        customFieldCount,
        attachmentCount: userAttachmentCount,
        hasSshKey: Boolean(sshKey),
        hasPasskey: Boolean(passkey),
      });
    }

    for (const child of group.groups) {
      walk(child, currentParts, false);
    }
  };

  walk(root, [], true);

  if (skippedRecycleBin > 0) {
    warnings.push(`${skippedRecycleBin} Einträge im KeePass-Papierkorb wurden automatisch ignoriert.`);
  }

  return {
    formatVersion: `${sourceDb.header.versionMajor}.${sourceDb.header.versionMinor}`,
    entries,
    skippedRecycleBin,
    warnings,
  };
}

function resolveOrCreateImportGroup(
  targetDb: KdbxTypes.Kdbx,
  folderName: string,
  folderCache: Map<string, KdbxTypes.KdbxGroup>,
  createdFolders: string[]
): KdbxTypes.KdbxGroup {
  const cleanName = folderName.trim().slice(0, 120) || 'Importiert';
  const cacheKey = cleanName.toLowerCase();
  const cached = folderCache.get(cacheKey);
  if (cached) return cached;

  const targetRoot = targetDb.getDefaultGroup();
  const existing = targetRoot.groups.find((g) => (g.name || '').trim().toLowerCase() === cacheKey);
  if (existing) {
    folderCache.set(cacheKey, existing);
    return existing;
  }

  const created = targetDb.createGroup(targetRoot, cleanName);
  folderCache.set(cacheKey, created);
  createdFolders.push(cleanName);
  return created;
}

function resolveSingleImportGroup(
  targetDb: KdbxTypes.Kdbx,
  options: { targetFolderId?: string; newFolderName?: string },
  createdFolders: string[],
  defaultName: string
): KdbxTypes.KdbxGroup {
  const targetRoot = targetDb.getDefaultGroup();
  if (options.targetFolderId) {
    const found = findGroupById(targetRoot, options.targetFolderId);
    if (found) return found;
  }
  const wanted = (options.newFolderName || '').trim().slice(0, 120) || defaultName;
  const existing = targetRoot.groups.find((g) => (g.name || '').trim().toLowerCase() === wanted.toLowerCase());
  if (existing) return existing;
  const created = targetDb.createGroup(targetRoot, wanted);
  createdFolders.push(wanted);
  return created;
}

export interface VaultImportExecutionOptions {
  folderMode: ImportFolderMode;
  targetFolderId?: string;
  newFolderName?: string;
  duplicateMode: ImportDuplicateMode;
  existingDuplicateKeys: Set<string>;
}

export async function importExternalKdbxIntoTarget(
  sourceDb: KdbxTypes.Kdbx,
  targetDb: KdbxTypes.Kdbx,
  options: VaultImportExecutionOptions
): Promise<{ importedCount: number; skippedDuplicates: number; createdFolders: string[]; warnings: string[] }> {
  const summary = extractExternalKdbxSummary(sourceDb);
  const createdFolders: string[] = [];
  const folderCache = new Map<string, KdbxTypes.KdbxGroup>();
  let singleGroup: KdbxTypes.KdbxGroup | null = null;

  if (options.folderMode === 'single') {
    singleGroup = resolveSingleImportGroup(targetDb, options, createdFolders, 'KeePass-Import');
  }

  let importedCount = 0;
  let skippedDuplicates = 0;

  for (const item of summary.entries) {
    const dupKey = buildDuplicateKey(item.title, item.username, item.url);
    if (options.duplicateMode === 'skip' && options.existingDuplicateKeys.has(dupKey)) {
      skippedDuplicates++;
      continue;
    }

    const targetGroup =
      options.folderMode === 'single'
        ? singleGroup!
        : resolveOrCreateImportGroup(targetDb, item.folderPath, folderCache, createdFolders);

    const src = item.entry;
    const copy = targetDb.createEntry(targetGroup);

    // Clone all fields (including ProtectedValue, TOTP, custom fields, and Passkeys)
    for (const [key, val] of src.fields.entries()) {
      if (FORBIDDEN_CUSTOM_FIELD_KEYS.has(key.toLowerCase())) continue;
      if (val instanceof kdbxweb.ProtectedValue) {
        copy.fields.set(key, kdbxweb.ProtectedValue.fromString(val.getText()));
      } else {
        const strVal = String(val);
        if (key === 'URL' && /^(javascript|data|vbscript):/i.test(strVal.trim())) {
          copy.fields.set(key, '');
        } else {
          copy.fields.set(key, strVal);
        }
      }
    }

    // Clone all binary attachments (files, SSH keys, KeeAgent.settings)
    for (const [binName, binVal] of src.binaries.entries()) {
      const { bytes, isProtected } = extractBinaryBytes(binVal);
      if (bytes.byteLength > 0 && bytes.byteLength <= 10 * 1024 * 1024) {
        await attachBinaryToEntry(targetDb, copy, sanitizeAttachmentName(binName), new Uint8Array(bytes), isProtected);
      }
    }

    // Clone KeePassXC metadata
    copy.tags = Array.isArray(src.tags) ? [...src.tags] : [];
    copy.times.expires = Boolean(src.times.expires);
    copy.times.expiryTime = src.times.expiryTime ? new Date(src.times.expiryTime.getTime()) : undefined;
    copy.autoType.enabled = src.autoType?.enabled !== false;
    copy.autoType.defaultSequence = src.autoType?.defaultSequence;
    copy.autoType.items = Array.isArray(src.autoType?.items)
      ? src.autoType.items.map((it) => ({
          window: String(it.window || ''),
          keystrokeSequence: String(it.keystrokeSequence || ''),
        }))
      : [];
    copy.overrideUrl = src.overrideUrl && !/^(javascript|data|vbscript):/i.test(src.overrideUrl.trim())
      ? src.overrideUrl
      : undefined;

    if (src.customData && copy.customData) {
      for (const [k, v] of src.customData.entries()) {
        if (FORBIDDEN_CUSTOM_FIELD_KEYS.has(k.toLowerCase())) continue;
        copy.customData.set(k, { value: v.value, lastModified: v.lastModified });
      }
    }

    copy.times.update();
    options.existingDuplicateKeys.add(dupKey);
    importedCount++;
  }

  return {
    importedCount,
    skippedDuplicates,
    createdFolders,
    warnings: summary.warnings,
  };
}

export async function importNormalizedEntriesIntoTarget(
  entries: ImportedEntryInput[],
  targetDb: KdbxTypes.Kdbx,
  options: VaultImportExecutionOptions
): Promise<{ importedCount: number; skippedDuplicates: number; createdFolders: string[] }> {
  const createdFolders: string[] = [];
  const folderCache = new Map<string, KdbxTypes.KdbxGroup>();
  let singleGroup: KdbxTypes.KdbxGroup | null = null;

  if (options.folderMode === 'single') {
    singleGroup = resolveSingleImportGroup(targetDb, options, createdFolders, 'Importiert');
  }

  let importedCount = 0;
  let skippedDuplicates = 0;

  for (const item of entries) {
    const safeUrl = /^(javascript|data|vbscript):/i.test((item.url || '').trim()) ? '' : (item.url || '').trim();
    const dupKey = buildDuplicateKey(item.title, item.username, safeUrl);
    if (options.duplicateMode === 'skip' && options.existingDuplicateKeys.has(dupKey)) {
      skippedDuplicates++;
      continue;
    }

    const targetGroup =
      options.folderMode === 'single'
        ? singleGroup!
        : resolveOrCreateImportGroup(targetDb, item.folder || 'Importiert', folderCache, createdFolders);

    const entry = targetDb.createEntry(targetGroup);
    entry.fields.set('Title', (item.title || 'Importierter Eintrag').trim());
    entry.fields.set('UserName', (item.username || '').trim());
    entry.fields.set('Password', kdbxweb.ProtectedValue.fromString(item.password || ''));
    entry.fields.set('URL', safeUrl);
    entry.fields.set('Notes', item.notes || '');

    if (item.totpSecret && item.totpSecret.trim()) {
      entry.fields.set(
        'otp',
        kdbxweb.ProtectedValue.fromString(formatTotpUri(item.totpSecret, item.title, item.username))
      );
    }

    if (Array.isArray(item.customFields)) {
      for (const cf of item.customFields) {
        const k = (cf.key || '').trim();
        if (
          !k ||
          STANDARD_FIELDS.has(k) ||
          PASSKEY_FIELD_SET.has(k) ||
          FORBIDDEN_CUSTOM_FIELD_KEYS.has(k.toLowerCase())
        ) {
          continue;
        }
        entry.fields.set(k, cf.protected ? kdbxweb.ProtectedValue.fromString(cf.value) : cf.value);
      }
    }

    if (item.passkey) {
      await applyPasskeyToEntry(entry, item.passkey);
    }

    if (item.expires && item.expiryTime) {
      const parsed = new Date(item.expiryTime);
      if (!Number.isNaN(parsed.getTime())) {
        entry.times.expires = true;
        entry.times.expiryTime = parsed;
      }
    }

    const cleanTags = (item.tags || []).map((t) => t.trim()).filter((t) => t && t !== 'Favorit');
    if (item.isFavorite) {
      cleanTags.push('Favorit');
    }
    entry.tags = Array.from(new Set(cleanTags));
    entry.times.update();

    options.existingDuplicateKeys.add(dupKey);
    importedCount++;
  }

  return {
    importedCount,
    skippedDuplicates,
    createdFolders,
  };
}

export function buildKdbxPreviewItems(
  summary: ExtractedExternalKdbxSummary,
  existingDuplicateKeys: Set<string>
): {
  items: VaultImportPreviewItemDto[];
  duplicateCount: number;
  folders: string[];
  totpCount: number;
  customFieldEntryCount: number;
  attachmentCount: number;
  sshKeyCount: number;
  passkeyCount: number;
} {
  let duplicateCount = 0;
  let totpCount = 0;
  let customFieldEntryCount = 0;
  let attachmentCount = 0;
  let sshKeyCount = 0;
  let passkeyCount = 0;
  const folderSet = new Set<string>();
  const items: VaultImportPreviewItemDto[] = [];

  for (const e of summary.entries) {
    folderSet.add(e.folderPath);
    const isDuplicate = existingDuplicateKeys.has(buildDuplicateKey(e.title, e.username, e.url));
    if (isDuplicate) duplicateCount++;
    if (e.hasTotp) totpCount++;
    if (e.customFieldCount > 0) customFieldEntryCount++;
    attachmentCount += e.attachmentCount;
    if (e.hasSshKey) sshKeyCount++;
    if (e.hasPasskey) passkeyCount++;

    if (items.length < 50) {
      items.push({
        title: e.title,
        username: e.username,
        url: e.url,
        folder: e.folderPath,
        hasPassword: e.hasPassword,
        hasTotp: e.hasTotp,
        customFieldCount: e.customFieldCount,
        attachmentCount: e.attachmentCount,
        hasSshKey: e.hasSshKey,
        hasPasskey: e.hasPasskey,
        isDuplicate,
      });
    }
  }

  return {
    items,
    duplicateCount,
    folders: Array.from(folderSet),
    totpCount,
    customFieldEntryCount,
    attachmentCount,
    sshKeyCount,
    passkeyCount,
  };
}

// ============================================================================
// Share Revocation: Exact Shared-Protected Audit & Atomic KDBX4 Rotation
// ============================================================================

export function buildShareRevokePlanEntries(
  db: KdbxTypes.Kdbx,
  itemType: 'entry' | 'folder',
  sourceItemId: string,
  sharedFields: ShareFieldOptions
): { sourceAvailable: boolean; totalProtectedItems: number; entries: RevokeShareEntryPlanDto[] } {
  const resolved = resolveKdbxShareSource(db, itemType, sourceItemId, sharedFields);
  if (!resolved) {
    return { sourceAvailable: false, totalProtectedItems: 0, entries: [] };
  }

  let totalProtectedItems = 0;
  const entries: RevokeShareEntryPlanDto[] = [];

  for (const filteredEntry of resolved.entries) {
    const hasSharedPassword = filteredEntry.password.length > 0;
    const hasSharedTotp = Boolean(sharedFields.includeTotp && filteredEntry.totpSecret.length > 0);
    const sharedProtectedCustomFields = sharedFields.includeCustomFields
      ? filteredEntry.customFields
          .filter((cf) => cf.protected && cf.value.length > 0)
          .map((cf) => ({ key: cf.key }))
      : [];
    const hasSharedSshKey = Boolean(sharedFields.includeSshKey && filteredEntry.sshKey);
    const hasSharedPasskey = Boolean(sharedFields.includePasskey && filteredEntry.passkey);
    const sharedProtectedAttachments = sharedFields.includeAttachments
      ? filteredEntry.attachments
          .filter(
            (att) =>
              att.isProtected &&
              !att.isKeeAgentSettings &&
              !att.isSshPrivateKey &&
              !att.isSshPublicKey
          )
          .map((att) => ({ name: att.name, sizeBytes: att.sizeBytes }))
      : [];

    const protectedItemCount =
      (hasSharedPassword ? 1 : 0) +
      (hasSharedTotp ? 1 : 0) +
      sharedProtectedCustomFields.length +
      (hasSharedSshKey ? 1 : 0) +
      (hasSharedPasskey ? 1 : 0) +
      sharedProtectedAttachments.length;

    if (protectedItemCount === 0) {
      continue;
    }

    totalProtectedItems += protectedItemCount;
    entries.push({
      entryId: filteredEntry.id,
      title: filteredEntry.title,
      username: filteredEntry.username,
      url: filteredEntry.url,
      hasSharedPassword,
      hasSharedTotp,
      sharedProtectedCustomFields,
      hasSharedSshKey,
      sshAttachmentName: hasSharedSshKey ? filteredEntry.sshKey?.attachmentName : undefined,
      hasSharedPasskey,
      passkeyRelyingParty: hasSharedPasskey ? filteredEntry.passkey?.relyingParty : undefined,
      passkeyUsername: hasSharedPasskey ? filteredEntry.passkey?.username : undefined,
      sharedProtectedAttachments,
      protectedItemCount,
    });
  }

  return {
    sourceAvailable: true,
    totalProtectedItems,
    entries,
  };
}

const MAX_ROTATE_ATTACHMENT_BYTES = 5 * 1024 * 1024;

export async function applyShareRevokeRotations(
  db: KdbxTypes.Kdbx,
  planEntries: RevokeShareEntryPlanDto[],
  rotations: RevokeShareEntryRotationInput[]
): Promise<{ rotatedItemsCount: number; rotatedEntriesCount: number }> {
  const planByEntryId = new Map(planEntries.map((p) => [p.entryId, p]));
  const root = db.getDefaultGroup();

  let rotatedItemsCount = 0;
  let rotatedEntriesCount = 0;

  for (const rot of rotations) {
    const plan = planByEntryId.get(rot.entryId);
    if (!plan) {
      throw new Error('Ungültige Eintrags-ID in der Rotationsanfrage');
    }
    const found = findEntryWithGroup(root, rot.entryId);
    if (!found) {
      throw new Error(`Eintrag „${plan.title}“ wurde im Tresor nicht gefunden`);
    }

    const entry = found.entry;
    let entryChangedCount = 0;
    let historyPushed = false;
    const ensureHistory = () => {
      if (!historyPushed) {
        entry.pushHistory();
        historyPushed = true;
      }
    };

    // 1. Rotate password (only if password was shared)
    if (typeof rot.newPassword === 'string' && rot.newPassword.length > 0) {
      if (!plan.hasSharedPassword) {
        throw new Error(`Passwort von „${plan.title}“ war nicht Bestandteil dieser Freigabe`);
      }
      const currentPwd = readFieldString(entry.fields.get('Password'));
      if (rot.newPassword === currentPwd) {
        throw new Error(`Das neue Passwort für „${plan.title}“ muss sich vom bisherigen Passwort unterscheiden`);
      }
      ensureHistory();
      entry.fields.set('Password', kdbxweb.ProtectedValue.fromString(rot.newPassword));
      entryChangedCount++;
    }

    // 2. Rotate or clear TOTP (only if TOTP was shared)
    if (rot.clearTotp) {
      if (!plan.hasSharedTotp) {
        throw new Error(`2FA/TOTP von „${plan.title}“ war nicht Bestandteil dieser Freigabe`);
      }
      ensureHistory();
      entry.fields.delete('otp');
      entry.fields.delete('TOTP');
      entry.fields.delete('TimeOtp-Secret-Base32');
      entry.fields.delete('TOTP Seed');
      entryChangedCount++;
    } else if (typeof rot.newTotpSecret === 'string' && rot.newTotpSecret.trim().length > 0) {
      if (!plan.hasSharedTotp) {
        throw new Error(`2FA/TOTP von „${plan.title}“ war nicht Bestandteil dieser Freigabe`);
      }
      const currentRawOtp = readFieldString(
        entry.fields.get('otp') ||
          entry.fields.get('TOTP') ||
          entry.fields.get('TimeOtp-Secret-Base32') ||
          entry.fields.get('TOTP Seed')
      );
      const nextSecret = parseTotpSecret(rot.newTotpSecret.trim());
      if (nextSecret && nextSecret === parseTotpSecret(currentRawOtp)) {
        throw new Error(`Das neue 2FA/TOTP-Secret für „${plan.title}“ muss sich vom bisherigen unterscheiden`);
      }
      ensureHistory();
      entry.fields.set(
        'otp',
        kdbxweb.ProtectedValue.fromString(
          formatTotpUri(rot.newTotpSecret.trim(), plan.title, plan.username)
        )
      );
      entryChangedCount++;
    }

    // 3. Rotate shared protected custom fields
    if (Array.isArray(rot.customFields) && rot.customFields.length > 0) {
      const allowedCustomKeys = new Set(plan.sharedProtectedCustomFields.map((f) => f.key));
      for (const cf of rot.customFields) {
        const key = String(cf.key || '').trim();
        const newValue = typeof cf.newValue === 'string' ? cf.newValue : '';
        if (!key || !newValue) continue;
        if (!allowedCustomKeys.has(key) || FORBIDDEN_CUSTOM_FIELD_KEYS.has(key.toLowerCase())) {
          throw new Error(`Zusatzfeld „${key}“ war kein geteiltes geschütztes Feld von „${plan.title}“`);
        }
        const currentVal = readFieldString(entry.fields.get(key));
        if (newValue === currentVal) {
          throw new Error(`Der neue Wert für „${key}“ (${plan.title}) muss sich vom bisherigen Wert unterscheiden`);
        }
        ensureHistory();
        entry.fields.set(key, kdbxweb.ProtectedValue.fromString(newValue));
        entryChangedCount++;
      }
    }

    // 4. Rotate SSH key (only if SSH key was shared)
    if (rot.newSshKey && rot.newSshKey.privateKeyPem.trim()) {
      if (!plan.hasSharedSshKey) {
        throw new Error(`SSH-Schlüssel von „${plan.title}“ war nicht Bestandteil dieser Freigabe`);
      }
      const currentSsh = extractAttachmentsAndSshKey(entry).sshKey;
      ensureHistory();
      await applySshKeyToEntry(db, entry, {
        enabled: true,
        attachmentName: rot.newSshKey.attachmentName || currentSsh?.attachmentName || 'id_ed25519',
        privateKeyPem: rot.newSshKey.privateKeyPem.trim(),
        publicKey: rot.newSshKey.publicKey.trim(),
        addAtOpen: currentSsh ? currentSsh.addAtOpen : true,
        removeAtClose: currentSsh ? currentSsh.removeAtClose : true,
        confirmUse: currentSsh ? currentSsh.confirmUse : false,
      });
      entryChangedCount++;
    }

    // 5. Rotate Passkey (only if Passkey was shared)
    if (rot.newPasskey && rot.newPasskey.credentialId) {
      if (!plan.hasSharedPasskey) {
        throw new Error(`Passkey von „${plan.title}“ war nicht Bestandteil dieser Freigabe`);
      }
      ensureHistory();
      await applyPasskeyToEntry(entry, {
        ...rot.newPasskey,
        enabled: true,
      });
      entryChangedCount++;
    }

    // 6. Replace or remove shared protected attachments
    const allowedAttachmentNames = new Set(plan.sharedProtectedAttachments.map((a) => a.name));

    if (Array.isArray(rot.removeAttachmentNames)) {
      for (const attName of rot.removeAttachmentNames) {
        const cleanName = String(attName || '').trim();
        if (!cleanName) continue;
        if (!allowedAttachmentNames.has(cleanName)) {
          throw new Error(`Anhang „${cleanName}“ war kein geteilter geschützter Anhang von „${plan.title}“`);
        }
        if (entry.binaries.has(cleanName)) {
          ensureHistory();
          entry.binaries.delete(cleanName);
          entryChangedCount++;
        }
      }
    }

    if (Array.isArray(rot.replaceAttachments)) {
      for (const rep of rot.replaceAttachments) {
        const oldName = String(rep.name || '').trim();
        if (!oldName || !rep.contentBase64) continue;
        if (!allowedAttachmentNames.has(oldName)) {
          throw new Error(`Anhang „${oldName}“ war kein geteilter geschützter Anhang von „${plan.title}“`);
        }
        const cleaned = rep.contentBase64.includes(',')
          ? rep.contentBase64.split(',').pop() || ''
          : rep.contentBase64;
        const buf = Buffer.from(cleaned, 'base64');
        if (buf.byteLength === 0 || buf.byteLength > MAX_ROTATE_ATTACHMENT_BYTES) {
          throw new Error(`Ersatzdatei für „${oldName}“ muss zwischen 1 Byte und 5 MB groß sein`);
        }
        const targetName = rep.newName?.trim()
          ? sanitizeAttachmentName(rep.newName.trim())
          : oldName;
        ensureHistory();
        entry.binaries.delete(oldName);
        await attachBinaryToEntry(
          db,
          entry,
          targetName,
          new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength),
          true
        );
        entryChangedCount++;
      }
    }

    if (entryChangedCount > 0) {
      entry.times.update();
      rotatedEntriesCount++;
      rotatedItemsCount += entryChangedCount;
    }
  }

  return { rotatedItemsCount, rotatedEntriesCount };
}




