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

export const LOGIN_PASSWORD_MIN_LENGTH = 8;
export const LOGIN_PASSWORD_MIN_CLASSES = 3;

export interface LoginPasswordPolicyEvaluation {
  valid: boolean;
  minLength: number;
  requiredClasses: number;
  hasMinLength: boolean;
  hasUppercase: boolean;
  hasLowercase: boolean;
  hasDigit: boolean;
  hasSymbol: boolean;
  metClassesCount: number;
  errorMessage: string | null;
}

export function evaluateLoginPasswordPolicy(password: string): LoginPasswordPolicyEvaluation {
  const value = password || '';
  const hasMinLength = value.length >= LOGIN_PASSWORD_MIN_LENGTH;
  const hasUppercase = /\p{Lu}/u.test(value);
  const hasLowercase = /\p{Ll}/u.test(value);
  const hasDigit = /[0-9]/.test(value);
  const hasSymbol = /[^\p{L}\p{N}\s]/u.test(value);
  const metClassesCount = [hasUppercase, hasLowercase, hasDigit, hasSymbol].filter(Boolean).length;
  const valid = hasMinLength && metClassesCount >= LOGIN_PASSWORD_MIN_CLASSES;

  let errorMessage: string | null = null;
  if (!valid) {
    const reasons: string[] = [];
    if (!hasMinLength) reasons.push(`mindestens ${LOGIN_PASSWORD_MIN_LENGTH} Zeichen`);
    if (metClassesCount < LOGIN_PASSWORD_MIN_CLASSES) {
      reasons.push(
        `mindestens ${LOGIN_PASSWORD_MIN_CLASSES} von 4 Zeichenarten (Großbuchstaben, Kleinbuchstaben, Zahlen, Sonderzeichen)`
      );
    }
    errorMessage = `Passwortrichtlinie nicht erfüllt: Erforderlich sind ${reasons.join(' sowie ')}.`;
  }

  return {
    valid,
    minLength: LOGIN_PASSWORD_MIN_LENGTH,
    requiredClasses: LOGIN_PASSWORD_MIN_CLASSES,
    hasMinLength,
    hasUppercase,
    hasLowercase,
    hasDigit,
    hasSymbol,
    metClassesCount,
    errorMessage,
  };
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
