import type {
  ImportFormatHint,
  ImportedEntryInput,
  VaultCustomField,
  VaultPasskeyDto,
} from './types.ts';

export const MAX_IMPORT_ENTRIES = 2000;
export const MAX_IMPORT_KDBX_BYTES = 20 * 1024 * 1024; // 20 MB
export const MAX_IMPORT_TEXT_BYTES = 10 * 1024 * 1024; // 10 MB
export const MAX_IMPORT_KEYFILE_BYTES = 512 * 1024; // 512 KB

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export interface ParsedTextImportResult {
  detectedFormat: string;
  detectedFormatLabel: string;
  entries: ImportedEntryInput[];
  warnings: string[];
}

export function buildDuplicateKey(title: string, username: string, url: string): string {
  const normTitle = (title || '').trim().toLowerCase();
  const normUser = (username || '').trim().toLowerCase();
  const normUrl = (url || '')
    .trim()
    .toLowerCase()
    .replace(/\/+$/, '');
  return `${normTitle}\u0000${normUser}\u0000${normUrl}`;
}

function safeKey(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 128) return null;
  if (FORBIDDEN_KEYS.has(trimmed.toLowerCase())) return null;
  return trimmed;
}

function cleanFolderName(raw: string | undefined | null): string {
  if (!raw) return 'Importiert';
  const cleaned = raw
    .replace(/\\/g, '/')
    .split('/')
    .map((segment) => segment.trim())
    .filter((segment) => segment.length > 0 && segment !== '.' && segment !== '..')
    .join(' / ');
  if (!cleaned) return 'Importiert';
  const lower = cleaned.toLowerCase();
  if (lower === 'root' || lower === 'general' || lower === 'allgemein' || lower === 'database') {
    return 'Importiert';
  }
  return cleaned.slice(0, 120);
}

function deriveTitleFromUrl(url: string, fallback = 'Importierter Eintrag'): string {
  const trimmed = (url || '').trim();
  if (!trimmed) return fallback;
  try {
    const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const parsed = new URL(candidate);
    if (parsed.hostname) {
      return parsed.hostname.replace(/^www\./i, '');
    }
  } catch {
    // ignore invalid URL
  }
  return trimmed.slice(0, 64) || fallback;
}

function stripBom(text: string): string {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/**
 * Detects whether a CSV header line uses semicolon or comma as delimiter.
 */
function detectCsvDelimiter(text: string): ',' | ';' {
  let inQuotes = false;
  let commaCount = 0;
  let semicolonCount = 0;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      if (inQuotes && text[i + 1] === '"') {
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (!inQuotes) {
      if (ch === '\n' || ch === '\r') break;
      if (ch === ',') commaCount++;
      else if (ch === ';') semicolonCount++;
    }
  }

  return semicolonCount > commaCount ? ';' : ',';
}

/**
 * RFC 4180 compliant CSV parser with support for quoted fields, escaped quotes,
 * embedded newlines, UTF-8 BOM stripping, and comma/semicolon auto-detection.
 */
export function parseCsvRecords(rawText: string): string[][] {
  const text = stripBom(rawText);
  if (!text.trim()) return [];
  const delimiter = detectCsvDelimiter(text);

  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"' && field.length === 0) {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (text[i + 1] === '\n') i++;
      row.push(field);
      field = '';
      if (row.some((c) => c.trim().length > 0)) {
        rows.push(row);
      }
      row = [];
    } else if (ch === '\n') {
      row.push(field);
      field = '';
      if (row.some((c) => c.trim().length > 0)) {
        rows.push(row);
      }
      row = [];
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.some((c) => c.trim().length > 0)) {
      rows.push(row);
    }
  }

  return rows;
}

function extractTotpValue(raw: string | undefined | null): string {
  if (!raw) return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    return trimmed;
  }
  const cleanSecret = trimmed.replace(/\s+/g, '');
  if (/^[A-Z2-7=]{8,}$/i.test(cleanSecret)) {
    return cleanSecret.toUpperCase();
  }
  return trimmed;
}

function parseBitwardenMultilineFields(raw: string): VaultCustomField[] {
  const result: VaultCustomField[] = [];
  if (!raw.trim()) return result;
  const lines = raw.split(/\r?\n/);
  for (const line of lines) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const key = safeKey(line.slice(0, idx));
    const value = line.slice(idx + 1).trim();
    if (!key) continue;
    result.push({
      key,
      value,
      protected: /secret|token|key|pin|pass|code/i.test(key),
    });
  }
  return result;
}

function parseTagsString(raw: string): string[] {
  if (!raw || !raw.trim()) return [];
  return Array.from(
    new Set(
      raw
        .split(/[;,]/)
        .map((t) => t.trim())
        .filter((t) => t.length > 0 && t.length <= 48 && t.toLowerCase() !== 'favorit')
    )
  );
}

/**
 * Parses an unencrypted Bitwarden / Vaultwarden JSON export.
 */
export function parseBitwardenJson(rawText: string): ParsedTextImportResult {
  const text = stripBom(rawText);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error('JSON-Datei ist ungültig oder beschädigt.');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('JSON-Struktur entspricht keinem unterstützten Passwortmanager-Export.');
  }

  const root = parsed as Record<string, unknown>;
  if (root.encrypted === true) {
    throw new Error(
      'Verschlüsselte Bitwarden-JSON-Exporte werden nicht direkt unterstützt. Bitte exportieren Sie als unverschlüsseltes JSON (.json) oder CSV.'
    );
  }

  if (!Array.isArray(root.items)) {
    throw new Error(
      'Bitwarden-JSON benötigt ein „items“-Array. Bitte prüfen Sie, ob es sich um einen gültigen Bitwarden-/Vaultwarden-Export handelt.'
    );
  }

  const folderMap = new Map<string, string>();
  if (Array.isArray(root.folders)) {
    for (const f of root.folders) {
      if (f && typeof f === 'object') {
        const rec = f as Record<string, unknown>;
        const id = typeof rec.id === 'string' ? rec.id : '';
        const name = typeof rec.name === 'string' ? rec.name : '';
        if (id && name) {
          folderMap.set(id, cleanFolderName(name));
        }
      }
    }
  }

  const entries: ImportedEntryInput[] = [];
  const warnings: string[] = [];

  for (const itemRaw of root.items) {
    if (entries.length >= MAX_IMPORT_ENTRIES) {
      warnings.push(
        `Maximal ${MAX_IMPORT_ENTRIES} Einträge pro Import unterstützt — restliche Einträge wurden ausgelassen.`
      );
      break;
    }
    if (!itemRaw || typeof itemRaw !== 'object') continue;
    const item = itemRaw as Record<string, unknown>;
    const itemType = Number(item.type || 1);
    const folderId = typeof item.folderId === 'string' ? item.folderId : '';
    const folder = folderId && folderMap.has(folderId) ? folderMap.get(folderId)! : 'Bitwarden-Import';
    const rawName = typeof item.name === 'string' ? item.name.trim() : '';
    const notes = typeof item.notes === 'string' ? item.notes : '';
    const isFavorite = Boolean(item.favorite);

    const customFields: VaultCustomField[] = [];
    if (Array.isArray(item.fields)) {
      for (const fRaw of item.fields) {
        if (!fRaw || typeof fRaw !== 'object') continue;
        const f = fRaw as Record<string, unknown>;
        const key = safeKey(typeof f.name === 'string' ? f.name : '');
        const value = f.value === null || f.value === undefined ? '' : String(f.value);
        if (!key) continue;
        const isHidden = Number(f.type) === 1;
        customFields.push({ key, value, protected: isHidden });
      }
    }

    let username = '';
    let password = '';
    let url = '';
    let totpSecret = '';
    let passkey: VaultPasskeyDto | null = null;
    const tags: string[] = [];

    if (itemType === 1 && item.login && typeof item.login === 'object') {
      // Login item
      const login = item.login as Record<string, unknown>;
      username = typeof login.username === 'string' ? login.username : '';
      password = typeof login.password === 'string' ? login.password : '';
      totpSecret = extractTotpValue(typeof login.totp === 'string' ? login.totp : '');

      if (Array.isArray(login.uris)) {
        const uriStrings = login.uris
          .map((u) => (u && typeof u === 'object' ? String((u as Record<string, unknown>).uri || '').trim() : ''))
          .filter(Boolean);
        if (uriStrings.length > 0) {
          url = uriStrings[0];
          for (let idx = 1; idx < uriStrings.length; idx++) {
            customFields.push({
              key: `URL ${idx + 1}`,
              value: uriStrings[idx],
              protected: false,
            });
          }
        }
      }

      if (Array.isArray(login.fido2Credentials) && login.fido2Credentials.length > 0) {
        const cred = login.fido2Credentials[0] as Record<string, unknown>;
        const rpId = typeof cred.rpId === 'string' ? cred.rpId : '';
        const credId = typeof cred.credentialId === 'string' ? cred.credentialId : '';
        const keyValue = typeof cred.keyValue === 'string' ? cred.keyValue : '';
        if (rpId || credId || keyValue) {
          passkey = {
            enabled: true,
            relyingParty: rpId,
            username: typeof cred.userName === 'string' ? cred.userName : username,
            credentialId: credId,
            userHandle: typeof cred.userHandle === 'string' ? cred.userHandle : '',
            privateKeyPem: keyValue,
            origin: url || (rpId ? `https://${rpId}` : undefined),
            backupEligible: true,
            backupState: true,
          };
        }
      }
    } else if (itemType === 2) {
      // Secure Note
      tags.push('Notiz');
    } else if (itemType === 3 && item.card && typeof item.card === 'object') {
      // Payment Card
      tags.push('Zahlungskarte');
      const card = item.card as Record<string, unknown>;
      const cardFields: Array<[string, string, boolean]> = [
        ['Karteninhaber', String(card.cardholderName || ''), false],
        ['Kartentyp', String(card.brand || ''), false],
        ['Kartennummer', String(card.number || ''), true],
        ['Ablaufmonat', String(card.expMonth || ''), false],
        ['Ablaufjahr', String(card.expYear || ''), false],
        ['Sicherheitscode', String(card.code || ''), true],
      ];
      for (const [k, v, prot] of cardFields) {
        if (v.trim()) customFields.push({ key: k, value: v.trim(), protected: prot });
      }
    } else if (itemType === 4 && item.identity && typeof item.identity === 'object') {
      // Identity
      tags.push('Identität');
      const ident = item.identity as Record<string, unknown>;
      const identMap: Array<[string, string]> = [
        ['Vorname', String(ident.firstName || '')],
        ['Nachname', String(ident.lastName || '')],
        ['Firma', String(ident.company || '')],
        ['E-Mail', String(ident.email || '')],
        ['Telefon', String(ident.phone || '')],
        ['Adresse', String(ident.address1 || '')],
        ['Ort', String(ident.city || '')],
        ['PLZ', String(ident.postalCode || '')],
        ['Land', String(ident.country || '')],
      ];
      username = String(ident.username || ident.email || '');
      for (const [k, v] of identMap) {
        if (v.trim()) customFields.push({ key: k, value: v.trim(), protected: false });
      }
    }

    const title = rawName || deriveTitleFromUrl(url, 'Bitwarden-Eintrag');
    entries.push({
      folder,
      title,
      username,
      password,
      url,
      notes,
      totpSecret,
      tags,
      customFields,
      passkey,
      isFavorite,
    });
  }

  return {
    detectedFormat: 'bitwarden_json',
    detectedFormatLabel: 'Bitwarden / Vaultwarden (JSON)',
    entries,
    warnings,
  };
}

interface CsvFormatSpec {
  id: string;
  label: string;
}

function detectCsvFormat(headersNorm: string[], formatHint: ImportFormatHint): CsvFormatSpec {
  if (formatHint === 'bitwarden_csv') {
    return { id: 'bitwarden_csv', label: 'Bitwarden / Vaultwarden (CSV)' };
  }
  if (formatHint === 'onepassword_csv') {
    return { id: 'onepassword_csv', label: '1Password (CSV)' };
  }
  if (formatHint === 'keepass_csv') {
    return { id: 'keepass_csv', label: 'KeePassXC / KeePass (CSV)' };
  }
  if (formatHint === 'browser_csv') {
    return { id: 'browser_csv', label: 'Browser-Passwörter (CSV)' };
  }
  if (formatHint === 'lastpass_csv') {
    return { id: 'lastpass_csv', label: 'LastPass (CSV)' };
  }
  if (formatHint === 'generic_csv') {
    return { id: 'generic_csv', label: 'Generisches CSV' };
  }

  const hSet = new Set(headersNorm);

  if (hSet.has('login_username') && hSet.has('login_password')) {
    return { id: 'bitwarden_csv', label: 'Bitwarden / Vaultwarden (CSV)' };
  }
  if (hSet.has('httprealm') || hSet.has('formactionorigin')) {
    return { id: 'firefox_csv', label: 'Mozilla Firefox (CSV)' };
  }
  if (hSet.has('grouping') && hSet.has('extra') && hSet.has('fav')) {
    return { id: 'lastpass_csv', label: 'LastPass (CSV)' };
  }
  if (
    hSet.has('group') &&
    hSet.has('title') &&
    (hSet.has('username') || hSet.has('user name')) &&
    hSet.has('password')
  ) {
    return { id: 'keepass_csv', label: 'KeePassXC / KeePass (CSV)' };
  }
  if (
    (hSet.has('one-time password') ||
      hSet.has('otpauth') ||
      hSet.has('website') ||
      hSet.has('urls')) &&
    hSet.has('title') &&
    hSet.has('password')
  ) {
    if (hSet.has('otpauth') && hSet.has('url') && !hSet.has('website')) {
      return { id: 'safari_csv', label: 'Safari / iCloud-Schlüsselbund (CSV)' };
    }
    return { id: 'onepassword_csv', label: '1Password (CSV)' };
  }
  if (hSet.has('name') && hSet.has('url') && hSet.has('username') && hSet.has('password')) {
    return { id: 'chrome_csv', label: 'Chrome / Edge / Brave (CSV)' };
  }

  return { id: 'generic_csv', label: 'CSV-Import (Automatisch zugeordnet)' };
}

function normalizeHeader(h: string): string {
  return h
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ' ');
}

function findColumnIndex(headersNorm: string[], candidates: string[]): number {
  for (const cand of candidates) {
    const idx = headersNorm.indexOf(cand);
    if (idx !== -1) return idx;
  }
  return -1;
}

export function parseCsvImport(
  rawText: string,
  formatHint: ImportFormatHint = 'auto'
): ParsedTextImportResult {
  const rows = parseCsvRecords(rawText);
  if (rows.length < 2) {
    throw new Error('Die CSV-Datei enthält keine importierbaren Einträge (Kopfzeile + mindestens 1 Datenzeile erforderlich).');
  }

  const rawHeaders = rows[0].map((h) => h.trim());
  const headersNorm = rawHeaders.map(normalizeHeader);
  const spec = detectCsvFormat(headersNorm, formatHint);

  const idxTitle = findColumnIndex(headersNorm, [
    'title',
    'name',
    'account',
    'entry',
    'titel',
    'bezeichnung',
  ]);
  const idxUsername = findColumnIndex(headersNorm, [
    'login_username',
    'username',
    'user name',
    'user',
    'login',
    'email',
    'e-mail',
    'benutzername',
  ]);
  const idxPassword = findColumnIndex(headersNorm, [
    'login_password',
    'password',
    'passwort',
    'pass',
    'secret',
  ]);
  const idxUrl = findColumnIndex(headersNorm, [
    'login_uri',
    'url',
    'website',
    'urls',
    'web site',
    'uri',
    'domain',
    'origin',
  ]);
  const idxNotes = findColumnIndex(headersNorm, [
    'notes',
    'note',
    'extra',
    'comments',
    'comment',
    'notizen',
    'beschreibung',
  ]);
  const idxFolder = findColumnIndex(headersNorm, [
    'folder',
    'group',
    'grouping',
    'category',
    'ordner',
    'gruppe',
    'kategorie',
  ]);
  const idxTotp = findColumnIndex(headersNorm, [
    'login_totp',
    'totp',
    'otp',
    'otpauth',
    'one-time password',
    '2fa',
    'totp secret',
  ]);
  const idxTags = findColumnIndex(headersNorm, ['tags', 'tag', 'labels', 'schlagwörter']);
  const idxFav = findColumnIndex(headersNorm, ['favorite', 'fav', 'starred', 'favorit']);
  const idxFields = findColumnIndex(headersNorm, ['fields', 'custom fields']);

  if (idxTitle === -1 && idxUsername === -1 && idxPassword === -1 && idxUrl === -1) {
    throw new Error(
      'Keine bekannten Spalten (z. B. Title/Name, Username, Password, URL) in der CSV-Kopfzeile gefunden.'
    );
  }

  const mappedIndices = new Set(
    [idxTitle, idxUsername, idxPassword, idxUrl, idxNotes, idxFolder, idxTotp, idxTags, idxFav, idxFields].filter(
      (i) => i >= 0
    )
  );

  // Columns to skip as noise when converting extra CSV columns to custom fields
  const ignoredExtraHeaders = new Set([
    'type',
    'reprompt',
    'icon',
    'last modified',
    'created',
    'timecreated',
    'timelastused',
    'timepasswordchanged',
    'httprealm',
    'formactionorigin',
    'guid',
    'archived',
    'collections',
  ]);

  const entries: ImportedEntryInput[] = [];
  const warnings: string[] = [];
  let skippedEmpty = 0;

  for (let r = 1; r < rows.length; r++) {
    if (entries.length >= MAX_IMPORT_ENTRIES) {
      warnings.push(
        `Maximal ${MAX_IMPORT_ENTRIES} Einträge pro Import unterstützt — restliche Zeilen wurden ausgelassen.`
      );
      break;
    }

    const cols = rows[r];
    const getCol = (idx: number) => (idx >= 0 && idx < cols.length ? cols[idx] : '');

    const rawTitle = getCol(idxTitle).trim();
    const username = getCol(idxUsername).trim();
    const password = getCol(idxPassword);
    const url = getCol(idxUrl).trim();
    const notes = getCol(idxNotes);
    const rawFolder = getCol(idxFolder).trim();
    const totpSecret = extractTotpValue(getCol(idxTotp));
    const tags = parseTagsString(getCol(idxTags));
    const favVal = getCol(idxFav).trim().toLowerCase();
    const isFavorite = favVal === '1' || favVal === 'true' || favVal === 'yes' || favVal === 'ja';

    if (!rawTitle && !username && !password && !url && !notes.trim()) {
      skippedEmpty++;
      continue;
    }

    const customFields: VaultCustomField[] = [];
    if (idxFields >= 0) {
      customFields.push(...parseBitwardenMultilineFields(getCol(idxFields)));
    }

    // Preserve any unknown non-empty CSV columns as KeePassXC custom fields
    for (let c = 0; c < rawHeaders.length; c++) {
      if (mappedIndices.has(c)) continue;
      const norm = headersNorm[c];
      if (!norm || ignoredExtraHeaders.has(norm)) continue;
      const val = (cols[c] ?? '').trim();
      if (!val) continue;
      const k = safeKey(rawHeaders[c]);
      if (!k) continue;
      customFields.push({
        key: k,
        value: val,
        protected: /secret|token|key|pin|pass|code|cvv/i.test(k),
      });
    }

    const defaultFolder =
      spec.id === 'chrome_csv' || spec.id === 'firefox_csv' || spec.id === 'safari_csv'
        ? 'Browser-Import'
        : 'Importiert';

    entries.push({
      folder: rawFolder ? cleanFolderName(rawFolder) : defaultFolder,
      title: rawTitle || deriveTitleFromUrl(url, 'CSV-Eintrag'),
      username,
      password,
      url,
      notes,
      totpSecret,
      tags,
      customFields,
      isFavorite,
    });
  }

  if (skippedEmpty > 0) {
    warnings.push(`${skippedEmpty} leere Zeilen wurden übersprungen.`);
  }

  return {
    detectedFormat: spec.id,
    detectedFormatLabel: spec.label,
    entries,
    warnings,
  };
}

export function parseTextImportFile(
  filename: string,
  text: string,
  formatHint: ImportFormatHint = 'auto'
): ParsedTextImportResult {
  const lowerName = (filename || '').toLowerCase();
  const trimmedStart = stripBom(text).trimStart();

  const looksJson =
    formatHint === 'bitwarden_json' ||
    lowerName.endsWith('.json') ||
    trimmedStart.startsWith('{');

  if (looksJson) {
    return parseBitwardenJson(text);
  }

  return parseCsvImport(text, formatHint);
}
