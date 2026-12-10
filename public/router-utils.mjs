export const DEFAULT_BASE_URL = 'https://platform.yeta.ai/v1';
export const PBKDF2_ITERATIONS = 100000;
export const VAULT_ALGORITHM = 'AES-256-GCM';

/**
 * Strips trailing slashes from a base URL after trimming whitespace.
 */
export function normalizeBaseUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return '';
  return rawUrl.trim().replace(/\/+$/, '');
}

/**
 * Validates custom key form fields before adding to the pool.
 */
export function validateCustomKeyInput({ name = '', baseUrl = '', apiKey = '', modelOverride = '' }) {
  const errors = {};
  const trimmedName = String(name).trim();
  const normalizedUrl = normalizeBaseUrl(String(baseUrl));
  const trimmedKey = String(apiKey).trim();
  const trimmedModel = String(modelOverride).trim();

  if (!normalizedUrl) {
    errors.baseUrl = 'Base URL wajib diisi (contoh: https://platform.yeta.ai/v1).';
  } else {
    try {
      const parsed = new URL(normalizedUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        errors.baseUrl = 'Base URL harus menggunakan protokol https:// atau http://.';
      }
    } catch {
      errors.baseUrl = 'Format Base URL tidak valid. Pastikan diawali https:// atau http://.';
    }
  }

  if (!trimmedKey) {
    errors.apiKey = 'API Key wajib diisi dan tidak boleh hanya spasi.';
  }

  if (Object.keys(errors).length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    errors: {},
    normalized: {
      name: trimmedName || 'Custom-Slot',
      baseUrl: normalizedUrl,
      apiKey: trimmedKey,
      modelOverride: trimmedModel,
    },
  };
}

/**
 * Validates a Yeta AI key entry (always targets DEFAULT_BASE_URL).
 */
export function validateYetaKeyInput({ name = '', apiKey = '' }) {
  const errors = {};
  const trimmedName = String(name).trim();
  const trimmedKey = String(apiKey).trim();

  if (!trimmedKey) {
    errors.apiKey = 'Yeta API Key wajib diisi dan tidak boleh kosong.';
  }

  if (Object.keys(errors).length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    errors: {},
    normalized: {
      name: trimmedName || 'YETA_KEY_1',
      baseUrl: DEFAULT_BASE_URL,
      apiKey: trimmedKey,
      modelOverride: '',
    },
  };
}

/**
 * Parses and validates raw CUSTOM_KEYS_JSON text pasted directly by the user.
 */
export function parseCustomKeysJsonInput(rawJsonText) {
  const trimmed = String(rawJsonText || '').trim();
  if (!trimmed) {
    return { valid: false, error: 'JSON CUSTOM_KEYS_JSON tidak boleh kosong.', items: [] };
  }

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { valid: false, error: 'Format JSON tidak valid. Pastikan berupa array JSON yang benar.', items: [] };
  }

  if (!Array.isArray(parsed)) {
    return { valid: false, error: 'CUSTOM_KEYS_JSON harus berupa array JSON: [{"name": "...", "baseUrl": "...", "apiKey": "..."}].', items: [] };
  }

  const normalizedItems = [];
  for (let i = 0; i < parsed.length; i += 1) {
    const entry = parsed[i];
    if (!entry || typeof entry !== 'object') {
      return { valid: false, error: `Item ke-${i + 1} bukan objek JSON yang valid.`, items: [] };
    }
    const validation = validateCustomKeyInput({
      name: entry.name || `Custom-${i + 1}`,
      baseUrl: entry.baseUrl || DEFAULT_BASE_URL,
      apiKey: entry.apiKey || '',
      modelOverride: entry.modelOverride || '',
    });
    if (!validation.valid) {
      const reason = validation.errors.baseUrl || validation.errors.apiKey || 'Data tidak valid';
      return { valid: false, error: `Item ke-${i + 1} (${entry.name || 'tanpa nama'}): ${reason}`, items: [] };
    }
    normalizedItems.push({
      ...validation.normalized,
      enabled: entry.enabled !== false,
    });
  }

  return { valid: true, error: '', items: normalizedItems };
}

function bytesToBase64(bytes) {
  if (typeof btoa === 'function') {
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }
  return Buffer.from(bytes).toString('base64');
}

function base64ToBytes(base64Str) {
  if (typeof atob === 'function') {
    const binary = atob(base64Str);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
  return new Uint8Array(Buffer.from(base64Str, 'base64'));
}

function getWebCrypto() {
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi || !cryptoApi.subtle) {
    throw new Error('Web Crypto API (AES-GCM) tidak tersedia di lingkungan ini.');
  }
  return cryptoApi;
}

async function deriveAesGcmKey(passphrase, saltBytes, iterations = PBKDF2_ITERATIONS) {
  const cryptoApi = getWebCrypto();
  const encoder = new TextEncoder();
  const baseKey = await cryptoApi.subtle.importKey(
    'raw',
    encoder.encode(String(passphrase)),
    { name: 'PBKDF2' },
    false,
    ['deriveKey'],
  );

  return cryptoApi.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * Encrypts any JSON-serializable data immediately using AES-256-GCM + PBKDF2-SHA256.
 * Compatible across browser Web Crypto and Node.js 20+ Web Crypto.
 */
export async function encryptVaultData(data, passphrase) {
  const pass = String(passphrase || '');
  if (!pass) {
    throw new Error('Vault passphrase tidak boleh kosong untuk enkripsi.');
  }
  const cryptoApi = getWebCrypto();
  const salt = cryptoApi.getRandomValues(new Uint8Array(16));
  const iv = cryptoApi.getRandomValues(new Uint8Array(12));
  const key = await deriveAesGcmKey(pass, salt, PBKDF2_ITERATIONS);
  const encoded = new TextEncoder().encode(JSON.stringify(data));
  const cipherBuffer = await cryptoApi.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    encoded,
  );

  return {
    v: 1,
    alg: VAULT_ALGORITHM,
    kdf: 'PBKDF2-SHA256',
    iter: PBKDF2_ITERATIONS,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ct: bytesToBase64(new Uint8Array(cipherBuffer)),
  };
}

/**
 * Decrypts an AES-256-GCM vault envelope created by encryptVaultData.
 */
export async function decryptVaultData(envelope, passphrase) {
  if (!envelope || typeof envelope !== 'object' || !envelope.ct || !envelope.iv || !envelope.salt) {
    throw new Error('Format data terenkripsi tidak valid.');
  }
  const pass = String(passphrase || '');
  if (!pass) {
    throw new Error('Passphrase diperlukan untuk mendekripsi vault.');
  }

  const cryptoApi = getWebCrypto();
  const salt = base64ToBytes(envelope.salt);
  const iv = base64ToBytes(envelope.iv);
  const ct = base64ToBytes(envelope.ct);
  const iterations = Number(envelope.iter) || PBKDF2_ITERATIONS;

  try {
    const key = await deriveAesGcmKey(pass, salt, iterations);
    const plainBuffer = await cryptoApi.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      ct,
    );
    const jsonStr = new TextDecoder('utf-8').decode(plainBuffer);
    return JSON.parse(jsonStr);
  } catch {
    throw new Error('Gagal mendekripsi vault: passphrase salah atau data terenkripsi rusak.');
  }
}

/**
 * Produces a short visual ciphertext preview (e.g. enc:gcm:v1:ab12cd...ef90)
 * without exposing plaintext API keys.
 */
export function formatCipherPreview(envelope) {
  if (!envelope || typeof envelope !== 'object' || !envelope.ct || !envelope.iv) {
    return 'enc:gcm:pending';
  }
  const ivHead = String(envelope.iv).slice(0, 8);
  const ctHead = String(envelope.ct).slice(0, 10);
  const ctTail = String(envelope.ct).slice(-6);
  return `enc:gcm:v1:${ivHead}.${ctHead}…${ctTail}`;
}

/**
 * Generates a cryptographically random secret token for ROUTER_MASTER_KEY or device vault key.
 */
export function generateRandomSecret(prefix = 'sk-router-', byteLength = 24) {
  const cryptoApi = getWebCrypto();
  const bytes = cryptoApi.getRandomValues(new Uint8Array(byteLength));
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}${hex}`;
}

/**
 * Safely encodes any JS value (including Unicode/emojis/non-ASCII characters)
 * into a UTF-8 Base64 string safe for HTTP headers (ISO-8859-1 compliant).
 */
export function encodeCustomKeysBase64(data) {
  const jsonStr = JSON.stringify(data);
  if (typeof TextEncoder !== 'undefined' && typeof btoa === 'function') {
    const bytes = new TextEncoder().encode(jsonStr);
    return bytesToBase64(bytes);
  }
  return Buffer.from(jsonStr, 'utf-8').toString('base64');
}

/**
 * Decodes a UTF-8 Base64 string back into parsed JSON safely.
 */
export function decodeCustomKeysBase64(base64Str) {
  if (typeof base64Str !== 'string' || !base64Str.trim()) return [];
  try {
    let jsonStr = '';
    if (typeof TextDecoder !== 'undefined' && typeof atob === 'function') {
      const bytes = base64ToBytes(base64Str.trim());
      jsonStr = new TextDecoder('utf-8').decode(bytes);
    } else {
      jsonStr = Buffer.from(base64Str.trim(), 'base64').toString('utf-8');
    }
    const parsed = JSON.parse(jsonStr);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

/**
 * Escapes HTML special characters to prevent XSS when building markup strings.
 */
export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Masks an API key for display while keeping prefix & suffix recognizable.
 */
export function maskApiKey(apiKey) {
  const key = String(apiKey || '').trim();
  if (!key) return '';
  if (key.length <= 8) return '••••••••';
  return `${key.slice(0, 6)}••••••${key.slice(-4)}`;
}

/**
 * Incrementally parses SSE text chunks while preserving incomplete trailing lines.
 */
export function parseSseChunkBuffer(bufferText) {
  const normalized = String(bufferText || '').replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const remainder = lines.pop() ?? '';
  const events = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith(':')) continue;
    if (!trimmed.startsWith('data:')) continue;

    const payload = trimmed.slice(5).trim();
    if (!payload) continue;

    if (payload === '[DONE]') {
      events.push({ done: true, content: '' });
      continue;
    }

    try {
      const parsed = JSON.parse(payload);
      if (parsed?.error) {
        const msg =
          typeof parsed.error === 'string'
            ? parsed.error
            : parsed.error.message || JSON.stringify(parsed.error);
        events.push({ done: false, content: '', raw: parsed, error: msg });
        continue;
      }
      const delta = parsed?.choices?.[0]?.delta?.content;
      const fallbackMessage = parsed?.choices?.[0]?.message?.content;
      const content =
        typeof delta === 'string'
          ? delta
          : typeof fallbackMessage === 'string'
            ? fallbackMessage
            : '';
      events.push({ done: false, content, raw: parsed });
    } catch {
      // Ignore partial or non-JSON SSE data lines gracefully
    }
  }

  return { events, remainder };
}

/**
 * Formats stored custom keys into the Netlify CUSTOM_KEYS_JSON array structure.
 */
export function buildExportJson(keys) {
  if (!Array.isArray(keys)) return '[]';
  const exported = keys
    .filter((item) => item && item.enabled !== false)
    .map((item) => ({
      name: String(item.name || 'Custom-Slot').trim(),
      baseUrl: normalizeBaseUrl(String(item.baseUrl || DEFAULT_BASE_URL)),
      apiKey: String(item.apiKey || '').trim(),
      modelOverride: String(item.modelOverride || '').trim(),
    }));
  return JSON.stringify(exported, null, 2);
}

/**
 * Builds standard Netlify .env lines from decrypted vault state.
 */
export function buildPlainEnvExport({ yetaKeys = [], masterKey = '', customKeys = [] }) {
  const lines = [];
  if (masterKey) {
    lines.push(`ROUTER_MASTER_KEY=${JSON.stringify(masterKey)}`);
  }
  const activeYeta = yetaKeys.filter((k) => k && k.enabled !== false && k.apiKey);
  activeYeta.forEach((item, index) => {
    const varName = /^YETA_KEY_/i.test(String(item.name || '').trim())
      ? String(item.name).trim()
      : `YETA_KEY_${index + 1}`;
    lines.push(`${varName}=${JSON.stringify(item.apiKey)}`);
  });
  const activeCustom = customKeys.filter((k) => k && k.enabled !== false && k.apiKey);
  if (activeCustom.length > 0) {
    const compactJson = JSON.stringify(
      activeCustom.map((item) => ({
        name: String(item.name || 'Custom-Slot').trim(),
        baseUrl: normalizeBaseUrl(String(item.baseUrl || DEFAULT_BASE_URL)),
        apiKey: String(item.apiKey || '').trim(),
        modelOverride: String(item.modelOverride || '').trim(),
      })),
    );
    lines.push(`CUSTOM_KEYS_JSON=${compactJson}`);
  }
  return lines.join('\n') || '# Belum ada key aktif untuk diekspor';
}

/**
 * Detects whether an upstream status/error indicates depleted tokens or exhausted quota.
 */
export function isQuotaExhaustedError(status, message = '') {
  if (Number(status) === 402) return true;
  if (Number(status) === 429 || Number(status) === 403) {
    return /(quota|insufficient|balance|credit|credits|exhausted|billing|limit exceeded|out of)/i.test(
      String(message || ''),
    );
  }
  return false;
}

/**
 * Computes aggregated API counts, token totals, remaining quota, usage, and exhausted APIs.
 */
export function computeDashboardMetrics(apiEntries = []) {
  const list = Array.isArray(apiEntries) ? apiEntries : [];
  let activeApis = 0;
  let disabledApis = 0;
  let totalQuotaTokens = 0;
  let totalUsedTokens = 0;
  let remainingTokens = 0;
  let unlimitedApiCount = 0;
  const exhaustedApis = [];

  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const enabled = item.enabled !== false;
    if (enabled) activeApis += 1;
    else disabledApis += 1;

    const tokenLimit = Math.max(0, Number(item.tokenLimit) || 0);
    const tokensUsed = Math.max(0, Number(item.tokensUsed) || 0);
    const isOverLimit = tokenLimit > 0 && tokensUsed >= tokenLimit;
    const isExhausted = Boolean(item.exhausted) || isOverLimit;

    totalUsedTokens += tokensUsed;
    if (tokenLimit > 0) {
      totalQuotaTokens += tokenLimit;
      remainingTokens += Math.max(0, tokenLimit - tokensUsed);
    } else {
      unlimitedApiCount += 1;
    }

    if (isExhausted) {
      exhaustedApis.push({
        id: item.id || item.name,
        name: item.name || 'API Slot',
        source: item.source || 'custom',
        reason: item.exhaustedReason || (isOverLimit ? 'Batas kuota token tercapai' : 'Token / kuota habis'),
        tokensUsed,
        tokenLimit,
      });
    }
  }

  const usagePercent =
    totalQuotaTokens > 0
      ? Math.min(100, Math.round((totalUsedTokens / totalQuotaTokens) * 100))
      : 0;

  return {
    totalApis: list.length,
    activeApis,
    disabledApis,
    exhaustedApis,
    exhaustedCount: exhaustedApis.length,
    totalQuotaTokens,
    totalUsedTokens,
    remainingTokens,
    unlimitedApiCount,
    usagePercent,
  };
}

/**
 * Updates a vault key entry with usage telemetry and automatic exhaustion flagging.
 */
export function applyUsageToVaultKey(entry, { totalTokens = 0, status = 200, errorMessage = '' } = {}) {
  if (!entry || typeof entry !== 'object') return entry;
  const added = Math.max(0, Number(totalTokens) || 0);
  const nextUsed = Math.max(0, Number(entry.tokensUsed) || 0) + added;
  const limit = Math.max(0, Number(entry.tokenLimit) || 0);
  const exhaustedByError = isQuotaExhaustedError(status, errorMessage);
  const exhaustedByLimit = limit > 0 && nextUsed >= limit;
  const exhausted = exhaustedByError || exhaustedByLimit || Boolean(entry.exhausted && status >= 400);

  let exhaustedReason = entry.exhaustedReason || '';
  if (exhaustedByError) {
    exhaustedReason = errorMessage ? `Provider (${status}): ${errorMessage.slice(0, 80)}` : `HTTP ${status} kuota habis`;
  } else if (exhaustedByLimit) {
    exhaustedReason = `Pemakaian (${nextUsed.toLocaleString('en-US')}) mencapai kuota (${limit.toLocaleString('en-US')})`;
  } else if (status >= 200 && status < 300 && !exhaustedByLimit) {
    exhaustedReason = '';
  }

  return {
    ...entry,
    tokensUsed: nextUsed,
    requestsCount: Math.max(0, Number(entry.requestsCount) || 0) + 1,
    lastStatus: status,
    lastError: status >= 400 ? String(errorMessage || `HTTP ${status}`).slice(0, 120) : '',
    lastUsedAt: new Date().toISOString(),
    exhausted: status >= 200 && status < 300 && !exhaustedByLimit ? false : exhausted,
    exhaustedReason,
  };
}

/**
 * Validates input from the Connected App / Web modal.
 */
export function validateConnectedAppInput({
  name = '',
  originUrl = '',
  clientType = 'Web App',
  model = '',
  notes = '',
} = {}) {
  const errors = {};
  const trimmedName = String(name).trim();
  const trimmedUrl = String(originUrl).trim();
  const trimmedModel = String(model).trim();
  const trimmedNotes = String(notes).trim();

  if (!trimmedName) {
    errors.name = 'Nama aplikasi atau website wajib diisi.';
  }

  let normalizedUrl = '';
  if (trimmedUrl) {
    try {
      const parsed = new URL(trimmedUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        errors.originUrl = 'URL harus diawali https:// atau http://.';
      } else {
        normalizedUrl = parsed.toString().replace(/\/+$/, '');
      }
    } catch {
      errors.originUrl = 'Format URL tidak valid (contoh: https://app-anda.netlify.app).';
    }
  }

  if (Object.keys(errors).length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    errors: {},
    normalized: {
      name: trimmedName,
      originUrl: normalizedUrl || 'Direct / Custom Client',
      clientType: String(clientType || 'Web App').trim() || 'Web App',
      model: trimmedModel || 'gpt-4o-mini',
      notes: trimmedNotes,
      status: 'connected',
    },
  };
}

/**
 * Merges browser-registered connected apps with live server-observed apps without duplicates.
 */
export function mergeConnectedApps(vaultApps = [], serverApps = []) {
  const result = [];
  const seen = new Map();

  for (const app of Array.isArray(vaultApps) ? vaultApps : []) {
    if (!app || typeof app !== 'object') continue;
    const key = `${String(app.name || '').toLowerCase()}|${normalizeBaseUrl(app.originUrl || '').toLowerCase()}`;
    const item = {
      ...app,
      requestsCount: Math.max(0, Number(app.requestsCount) || 0),
      tokensUsed: Math.max(0, Number(app.tokensUsed) || 0),
      source: app.source || 'registered',
    };
    seen.set(key, result.length);
    result.push(item);
  }

  for (const srv of Array.isArray(serverApps) ? serverApps : []) {
    if (!srv || typeof srv !== 'object') continue;
    const key = `${String(srv.name || '').toLowerCase()}|${normalizeBaseUrl(srv.originUrl || '').toLowerCase()}`;
    if (seen.has(key)) {
      const idx = seen.get(key);
      const existing = result[idx];
      result[idx] = {
        ...existing,
        requestsCount: Math.max(existing.requestsCount, Number(srv.requestsCount) || 0),
        tokensUsed: Math.max(existing.tokensUsed, Number(srv.tokensUsed) || 0),
        lastModel: srv.lastModel || existing.lastModel || existing.model || '',
        lastSeenAt: srv.lastSeenAt || existing.lastSeenAt || '',
        status: 'connected',
      };
    } else {
      seen.set(key, result.length);
      result.push({
        id: srv.id || `srv_${seen.size}`,
        name: srv.name || 'Client',
        originUrl: srv.originUrl || 'Direct API Call',
        clientType: srv.clientType || 'Web App',
        model: srv.lastModel || 'gpt-4o-mini',
        lastModel: srv.lastModel || '',
        requestsCount: Math.max(0, Number(srv.requestsCount) || 0),
        tokensUsed: Math.max(0, Number(srv.tokensUsed) || 0),
        lastSeenAt: srv.lastSeenAt || '',
        status: 'connected',
        source: 'server-live',
      });
    }
  }

  return result;
}

export const OperationType = Object.freeze({
  CREATE: 'create',
  UPDATE: 'update',
  DELETE: 'delete',
  LIST: 'list',
  GET: 'get',
  WRITE: 'write',
});

/**
 * Validates Sign Up form fields strictly (never permits empty/short passwords or mismatched confirmation).
 */
export function validateSignUpInput({
  displayName = '',
  email = '',
  password = '',
  confirmPassword = '',
} = {}) {
  const errors = {};
  const trimmedName = String(displayName).trim();
  const trimmedEmail = String(email).trim().toLowerCase();
  const pass = String(password);
  const confirm = String(confirmPassword);

  if (!trimmedName || trimmedName.length < 2) {
    errors.displayName = 'Nama lengkap minimal 2 karakter.';
  } else if (trimmedName.length > 80) {
    errors.displayName = 'Nama lengkap maksimal 80 karakter.';
  }

  if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
    errors.email = 'Masukkan alamat email yang valid.';
  } else if (trimmedEmail.length > 160) {
    errors.email = 'Alamat email maksimal 160 karakter.';
  }

  if (!pass || pass.length < 6) {
    errors.password = 'Kata sandi minimal 6 karakter.';
  }

  if (!confirm || confirm !== pass) {
    errors.confirmPassword = 'Konfirmasi kata sandi tidak cocok.';
  }

  if (Object.keys(errors).length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    errors: {},
    normalized: {
      displayName: trimmedName,
      email: trimmedEmail,
      password: pass,
    },
  };
}

/**
 * Validates Login form fields before submitting to Firebase Authentication.
 */
export function validateLoginInput({ email = '', password = '' } = {}) {
  const errors = {};
  const trimmedEmail = String(email).trim().toLowerCase();
  const pass = String(password);

  if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
    errors.email = 'Masukkan alamat email yang valid.';
  }

  if (!pass) {
    errors.password = 'Kata sandi wajib diisi.';
  }

  if (Object.keys(errors).length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    errors: {},
    normalized: {
      email: trimmedEmail,
      password: pass,
    },
  };
}

/**
 * Maps Firebase Auth error codes into clear Indonesian guidance without exposing internals.
 */
export function mapFirebaseAuthError(errorCode = '', fallbackMessage = '') {
  const code = String(errorCode || '').trim();
  switch (code) {
    case 'auth/operation-not-allowed':
      return 'Metode Login Email/Password belum diaktifkan di Firebase Console proyek ini. Aktifkan di Authentication -> Sign-in method -> Email/Password, atau gunakan Masuk dengan Google.';
    case 'auth/email-already-in-use':
      return 'Email ini sudah terdaftar. Silakan masuk melalui formulir Login.';
    case 'auth/invalid-credential':
    case 'auth/wrong-password':
    case 'auth/user-not-found':
      return 'Email atau kata sandi salah. Periksa kembali kredensial Anda.';
    case 'auth/weak-password':
      return 'Kata sandi terlalu lemah. Gunakan minimal 6 karakter kombinasi huruf dan angka.';
    case 'auth/invalid-email':
      return 'Format alamat email tidak valid.';
    case 'auth/too-many-requests':
      return 'Terlalu banyak percobaan gagal. Tunggu beberapa saat lalu coba lagi.';
    case 'auth/popup-closed-by-user':
      return 'Popup login Google ditutup sebelum selesai.';
    case 'auth/popup-blocked':
      return 'Popup login diblokir browser. Izinkan popup untuk melanjutkan Masuk dengan Google.';
    case 'auth/unauthorized-domain':
      return 'Domain ini belum diotorisasi di Firebase Console (Authentication -> Settings -> Authorized domains).';
    case 'auth/network-request-failed':
      return 'Koneksi jaringan bermasalah saat menghubungi layanan autentikasi.';
    default:
      return fallbackMessage || 'Gagal memproses autentikasi. Silakan coba lagi.';
  }
}

/**
 * Isolates encrypted vault localStorage slot per authenticated user UID.
 */
export function getUserVaultStorageKey(uid) {
  const cleanUid = String(uid || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 128);
  return cleanUid ? `mighty_ai_router_vault_v1_${cleanUid}` : 'mighty_ai_router_vault_v1_anon';
}

export function getUserVaultModeStorageKey(uid) {
  const cleanUid = String(uid || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 128);
  return cleanUid ? `mighty_ai_router_mode_v1_${cleanUid}` : 'mighty_ai_router_mode_v1_anon';
}

/**
 * Derives a deterministic AES-GCM passphrase bound to the user's permanent Firebase Auth UID.
 * This ensures API keys encrypted in the cloud vault can be decrypted across all browsers and devices
 * where the user logs into their account, without requiring manual passphrase entry.
 */
export function getAccountDerivedPassphrase(uid) {
  const cleanUid = String(uid || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 128);
  if (!cleanUid) return '';
  return `mighty-vault-account-key-v1:${cleanUid}`;
}

/**
 * Builds schema-compliant UserProfile payload matching firebase-blueprint.json bounds.
 */
export function buildFirestoreUserProfilePayload({ uid, displayName, email }) {
  const safeUid = String(uid || '').trim().slice(0, 128);
  const safeEmail = String(email || '').trim().toLowerCase().slice(0, 160);
  const fallbackName = safeEmail ? safeEmail.split('@')[0] : 'Pengguna Mighty';
  const safeName = (String(displayName || '').trim() || fallbackName).slice(0, 80);
  return {
    uid: safeUid,
    displayName: safeName,
    email: safeEmail,
    role: 'user',
  };
}

/**
 * Builds structured FirestoreErrorInfo JSON object matching security diagnostics spec.
 */
export function createFirestoreErrorInfo(error, operationType, path, currentUser = null) {
  return {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: currentUser?.uid ?? null,
      email: currentUser?.email ?? null,
      emailVerified: currentUser?.emailVerified ?? null,
      isAnonymous: currentUser?.isAnonymous ?? null,
      tenantId: currentUser?.tenantId ?? null,
      providerInfo: Array.isArray(currentUser?.providerData)
        ? currentUser.providerData.map((provider) => ({
            providerId: provider.providerId ?? null,
            email: provider.email ?? null,
          }))
        : [],
    },
    operationType,
    path: path ?? null,
  };
}

/**
 * Derives a deterministic 64-char hex SHA-256 document ID for Firestore /gatewayPools/{poolId}
 * from a user's Router Master Key. Compatible across Web Crypto and Node.js 20+.
 */
export async function deriveGatewayPoolId(routerMasterKey) {
  const cleanKey = String(routerMasterKey || '').trim();
  if (!cleanKey) return '';
  const cryptoApi = getWebCrypto();
  const data = new TextEncoder().encode(`mighty-gateway-id:${cleanKey}`);
  const hashBuffer = await cryptoApi.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer), (b) => b.toString(16).padStart(2, '0')).join('');
}
