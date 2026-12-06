import React from 'react';
import { Check, Circle, X } from 'lucide-react';
import { evaluateLoginPasswordPolicy } from '../utils/password';

interface PasswordPolicyChecklistProps {
  password: string;
}

export function PasswordPolicyChecklist({ password }: PasswordPolicyChecklistProps) {
  const policy = evaluateLoginPasswordPolicy(password);
  const hasInput = password.length > 0;
  const classesOk = policy.metClassesCount >= policy.requiredClasses;

  const characterClasses = [
    { key: 'upper', label: 'Großbuchstaben (A–Z)', met: policy.hasUppercase },
    { key: 'lower', label: 'Kleinbuchstaben (a–z)', met: policy.hasLowercase },
    { key: 'digit', label: 'Zahlen (0–9)', met: policy.hasDigit },
    { key: 'symbol', label: 'Sonderzeichen (!@#$%&*…)', met: policy.hasSymbol },
  ];

  return (
    <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-2.5 text-xs">
      <div className="flex items-center justify-between gap-2">
        <span className="font-medium text-slate-800 dark:text-slate-200">Passwortrichtlinie (Anmeldung)</span>
        <span
          className={`font-medium tabular-nums ${
            !hasInput
              ? 'text-slate-500 dark:text-slate-400'
              : policy.valid
                ? 'text-emerald-700 dark:text-emerald-400'
                : 'text-amber-700 dark:text-amber-400'
          }`}
        >
          {!hasInput ? 'Erforderlich' : policy.valid ? 'Richtlinie erfüllt' : 'Unvollständig'}
        </span>
      </div>

      {/* Mandatory minimum length */}
      <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800">
        <span className="inline-flex items-center gap-1.5 min-w-0">
          {policy.hasMinLength ? (
            <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
          ) : hasInput ? (
            <X className="w-3.5 h-3.5 text-red-600 dark:text-red-400 shrink-0" />
          ) : (
            <Circle className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          )}
          <span
            className={
              policy.hasMinLength
                ? 'text-emerald-800 dark:text-emerald-300 font-medium'
                : 'text-slate-700 dark:text-slate-300'
            }
          >
            Mindestens {policy.minLength} Zeichen (Pflicht)
          </span>
        </span>
        <span className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
          {password.length}/{policy.minLength}
        </span>
      </div>

      {/* 3 of 4 character classes */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between gap-2">
          <span
            className={`font-medium ${
              classesOk
                ? 'text-emerald-800 dark:text-emerald-300'
                : 'text-slate-700 dark:text-slate-300'
            }`}
          >
            Mindestens {policy.requiredClasses} von 4 Zeichenarten
          </span>
          <span
            className={`font-mono tabular-nums text-[11px] font-medium ${
              classesOk
                ? 'text-emerald-700 dark:text-emerald-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            {policy.metClassesCount}/4 erfüllt
          </span>
        </div>

        <div className="grid sm:grid-cols-2 gap-1.5">
          {characterClasses.map((item) => (
            <div key={item.key} className="flex items-center gap-1.5">
              {item.met ? (
                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
              ) : (
                <Circle className="w-3 h-3 text-slate-400 shrink-0" />
              )}
              <span
                className={
                  item.met
                    ? 'text-slate-900 dark:text-slate-100'
                    : 'text-slate-500 dark:text-slate-400'
                }
              >
                {item.label}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
