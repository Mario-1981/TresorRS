import * as OTPAuth from 'otpauth';

export interface GeneratorOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
}

export function generateSecurePassword(options: GeneratorOptions): string {
  const sets: string[] = [];
  if (options.uppercase) sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
  if (options.lowercase) sets.push('abcdefghijkmnopqrstuvwxyz');
  if (options.digits) sets.push('23456789');
  if (options.symbols) sets.push('!@#$%^&*-_=+?');
  if (sets.length === 0) sets.push('abcdefghijkmnopqrstuvwxyz23456789');

  const all = sets.join('');
  const length = Math.max(8, Math.min(64, options.length));

  const randomIndex = (max: number): number => {
    const arr = new Uint32Array(1);
    const limit = Math.floor(0xffffffff / max) * max;
    while (true) {
      crypto.getRandomValues(arr);
      if (arr[0] < limit) return arr[0] % max;
    }
  };

  const chars: string[] = sets.map((set) => set[randomIndex(set.length)]);
  while (chars.length < length) {
    chars.push(all[randomIndex(all.length)]);
  }

  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join('');
}

export function evaluatePasswordStrength(password: string): {
  label: string;
  tone: 'weak' | 'medium' | 'strong';
  bits: number;
} {
  if (!password) return { label: 'Leer', tone: 'weak', bits: 0 };
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 32;
  const bits = Math.round(password.length * Math.log2(Math.max(pool, 1)));
  if (bits >= 80) return { label: 'Sehr stark', tone: 'strong', bits };
  if (bits >= 55) return { label: 'Solide', tone: 'medium', bits };
  return { label: 'Schwach', tone: 'weak', bits };
}

export function computeTotpCode(secretRaw: string): { code: string; remainingSeconds: number } | null {
  const clean = secretRaw.replace(/\s+/g, '').toUpperCase();
  if (!clean || clean.length < 8) return null;
  try {
    const totp = new OTPAuth.TOTP({
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(clean),
    });
    const code = totp.generate();
    const remainingSeconds = 30 - (Math.floor(Date.now() / 1000) % 30);
    return { code, remainingSeconds };
  } catch {
    return null;
  }
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  try {
    return new Intl.DateTimeFormat('de-DE', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(iso));
  } catch {
    return '—';
  }
}

export function isSafeHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}
