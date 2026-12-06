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
  const value = typeof password === 'string' ? password : '';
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
    if (!hasMinLength) {
      reasons.push(`mindestens ${LOGIN_PASSWORD_MIN_LENGTH} Zeichen`);
    }
    if (metClassesCount < LOGIN_PASSWORD_MIN_CLASSES) {
      reasons.push(
        `mindestens ${LOGIN_PASSWORD_MIN_CLASSES} von 4 Zeichenarten (Großbuchstaben, Kleinbuchstaben, Zahlen, Sonderzeichen; aktuell ${metClassesCount}/4)`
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

export function assertLoginPasswordPolicy(password: string): void {
  const evaluation = evaluateLoginPasswordPolicy(password);
  if (!evaluation.valid) {
    throw new Error(
      evaluation.errorMessage ||
        'Das Anmeldepasswort muss mindestens 8 Zeichen lang sein und 3 von 4 Zeichenarten erfüllen (Großbuchstaben, Kleinbuchstaben, Zahlen, Sonderzeichen).'
    );
  }
}
