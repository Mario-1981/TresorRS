import crypto from 'node:crypto';

const EPHEMERAL_MASTER_KEY = crypto.randomBytes(32);

export function hasPersistentEncryptionKey(): boolean {
  return Boolean(process.env.VAULT_ENCRYPTION_KEY && process.env.VAULT_ENCRYPTION_KEY.trim().length >= 16);
}

function getEncryptionKey(): Buffer {
  const envKey = process.env.VAULT_ENCRYPTION_KEY?.trim();
  if (envKey && envKey.length >= 16) {
    return crypto.createHash('sha256').update(envKey, 'utf8').digest();
  }
  return EPHEMERAL_MASTER_KEY;
}

export function hashSecret(secret: string): string {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(secret, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('hex')}$${derived.toString('hex')}`;
}

export function verifySecret(secret: string, storedHash: string | null): boolean {
  if (!storedHash || !storedHash.startsWith('scrypt$')) {
    return false;
  }
  const parts = storedHash.split('$');
  if (parts.length !== 3) {
    return false;
  }
  const salt = Buffer.from(parts[1], 'hex');
  const expected = Buffer.from(parts[2], 'hex');
  const actual = crypto.scryptSync(secret, salt, expected.length, { N: 16384, r: 8, p: 1 });
  if (actual.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(actual, expected);
}

export function encryptSecret(plaintext: string): string {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `gcm$${iv.toString('base64')}$${tag.toString('base64')}$${encrypted.toString('base64')}`;
}

export function decryptSecret(ciphertext: string): string {
  if (!ciphertext) {
    return '';
  }
  const parts = ciphertext.split('$');
  if (parts.length !== 4 || parts[0] !== 'gcm') {
    throw new Error('Ungültiges Verschlüsselungsformat');
  }
  const key = getEncryptionKey();
  const iv = Buffer.from(parts[1], 'base64');
  const tag = Buffer.from(parts[2], 'base64');
  const encrypted = Buffer.from(parts[3], 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  return decrypted.toString('utf8');
}

function randomCharFrom(alphabet: string): string {
  const maxValid = Math.floor(256 / alphabet.length) * alphabet.length;
  while (true) {
    const byte = crypto.randomBytes(1)[0];
    if (byte < maxValid) {
      return alphabet[byte % alphabet.length];
    }
  }
}

export function generateKdbxPassword(length = 32): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%^&*-_=+?';
  const all = upper + lower + digits + symbols;

  const chars: string[] = [
    randomCharFrom(upper),
    randomCharFrom(lower),
    randomCharFrom(digits),
    randomCharFrom(symbols),
  ];

  for (let i = chars.length; i < length; i++) {
    chars.push(randomCharFrom(all));
  }

  // Fisher-Yates shuffle using CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join('');
}

export function generateWebDavToken(): string {
  return `trs_${crypto.randomBytes(24).toString('base64url')}`;
}

export function generateSessionToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}

export function computeEtag(buffer: Uint8Array | Buffer): string {
  return `"${crypto.createHash('sha256').update(buffer).digest('hex').slice(0, 24)}"`;
}
