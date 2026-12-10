import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_BASE_URL = 'https://platform.yeta.ai/v1';

export const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Custom-Keys, X-Test-Only-Custom, X-App-Name',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Expose-Headers': 'X-Router-Key-Slot, X-Router-Attempts',
};

const runtimeTelemetry = {
  lastModelUsed: '',
  lastSlotUsed: '',
  lastResponseAt: '',
  totalRequests: 0,
  totalTokens: 0,
  slotStats: new Map(),
  connectedClients: new Map(),
};

const runtimeGatewayPools = new Map();
let runtimeGatewayPublicFlag = { masterKeyRequired: false, checkedAt: 0 };

export function resetRuntimeGatewayPools() {
  runtimeGatewayPools.clear();
  runtimeGatewayPublicFlag = { masterKeyRequired: false, checkedAt: 0 };
}

export function resetRuntimeTelemetry() {
  runtimeTelemetry.lastModelUsed = '';
  runtimeTelemetry.lastSlotUsed = '';
  runtimeTelemetry.lastResponseAt = '';
  runtimeTelemetry.totalRequests = 0;
  runtimeTelemetry.totalTokens = 0;
  runtimeTelemetry.slotStats.clear();
  runtimeTelemetry.connectedClients.clear();
  runtimeGatewayPools.clear();
  runtimeGatewayPublicFlag = { masterKeyRequired: false, checkedAt: 0 };
}

export function isQuotaExhaustedError(status, message = '') {
  if (status === 402) return true;
  if (status === 429 || status === 403) {
    return /(quota|insufficient|balance|credit|credits|exhausted|billing|limit exceeded|out of)/i.test(
      String(message || ''),
    );
  }
  return false;
}

function maskSecretKey(apiKey) {
  const key = String(apiKey || '').trim();
  if (!key) return '';
  if (key.length <= 8) return '••••••••';
  return `${key.slice(0, 6)}••••••${key.slice(-4)}`;
}

function extractClientAppInfo(req) {
  const explicitApp = (req.headers.get('x-app-name') || '').trim();
  const origin = (req.headers.get('origin') || '').trim();
  const referer = (req.headers.get('referer') || '').trim();
  const userAgent = (req.headers.get('user-agent') || '').trim();

  let originHost = '';
  const sourceUrl = origin || referer;
  if (sourceUrl) {
    try {
      const parsed = new URL(sourceUrl);
      originHost = parsed.origin;
    } catch {
      originHost = sourceUrl.slice(0, 120);
    }
  }

  let name = explicitApp;
  if (!name && originHost) {
    try {
      name = new URL(originHost).hostname;
    } catch {
      name = originHost;
    }
  }
  if (!name) {
    if (/curl/i.test(userAgent)) name = 'cURL CLI Client';
    else if (/node|undici|axios/i.test(userAgent)) name = 'Node.js Backend Client';
    else if (/python|httpx|openai/i.test(userAgent)) name = 'Python / OpenAI SDK';
    else name = 'External API Client';
  }

  const key = `${name}|${originHost || 'direct'}`;
  return {
    key,
    name: name.slice(0, 60),
    originUrl: originHost || 'Direct API Call',
    clientType: originHost ? 'Web App' : 'CLI / SDK',
  };
}

function recordClientAppRequest(clientInfo, { model = '', tokens = 0 } = {}) {
  const existing = runtimeTelemetry.connectedClients.get(clientInfo.key) || {
    id: clientInfo.key,
    name: clientInfo.name,
    originUrl: clientInfo.originUrl,
    clientType: clientInfo.clientType,
    requestsCount: 0,
    tokensUsed: 0,
    lastModel: '',
    lastSeenAt: '',
    source: 'server-live',
  };
  existing.requestsCount += 1;
  existing.tokensUsed += Math.max(0, Number(tokens) || 0);
  if (model) existing.lastModel = model;
  existing.lastSeenAt = new Date().toISOString();
  runtimeTelemetry.connectedClients.set(clientInfo.key, existing);
}

function updateSlotTelemetry(slotName, patch = {}) {
  const prev = runtimeTelemetry.slotStats.get(slotName) || {
    requestsCount: 0,
    tokensUsed: 0,
    lastStatus: null,
    lastError: '',
    exhausted: false,
    lastModel: '',
    lastUsedAt: '',
  };
  const next = {
    ...prev,
    ...patch,
    requestsCount: prev.requestsCount + (patch.incrementRequest ? 1 : 0),
    tokensUsed: prev.tokensUsed + (Number(patch.addTokens) || 0),
    lastUsedAt: new Date().toISOString(),
  };
  delete next.incrementRequest;
  delete next.addTokens;
  runtimeTelemetry.slotStats.set(slotName, next);
}

/**
 * Normalizes an upstream base URL by trimming whitespace, validating http/https,
 * and removing any trailing slashes to prevent double-slash 404 errors.
 */
export function normalizeBaseUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return parsed.toString().replace(/\/+$/, '');
  } catch {
    return null;
  }
}

/**
 * Ensures header values only contain safe printable ASCII characters (0x20-0x7E)
 * so Response headers never throw TypeError on non-ISO-8859-1 characters.
 */
export function sanitizeHeaderValue(value, fallback = 'unknown') {
  if (typeof value !== 'string') return fallback;
  const cleaned = value
    .replace(/[^\x20-\x7E]+/g, '_')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned || fallback;
}

/**
 * Safely decodes a Base64 UTF-8 JSON array from the X-Custom-Keys header.
 * Returns an array of normalized, active key slot objects.
 */
export function decodeCustomKeysHeader(headerValue) {
  if (typeof headerValue !== 'string' || !headerValue.trim()) {
    return [];
  }
  try {
    const jsonStr = Buffer.from(headerValue.trim(), 'base64').toString('utf-8');
    const parsed = JSON.parse(jsonStr);
    if (!Array.isArray(parsed)) return [];
    return normalizeKeyEntries(parsed, 'header-custom');
  } catch {
    return [];
  }
}

/**
 * Normalizes an array of raw key config objects into valid, enabled key slots.
 */
export function normalizeKeyEntries(entries, source = 'custom') {
  if (!Array.isArray(entries)) return [];
  const slots = [];
  entries.forEach((item, index) => {
    if (!item || typeof item !== 'object') return;
    if (item.enabled === false) return;

    const apiKey = typeof item.apiKey === 'string' ? item.apiKey.trim() : '';
    if (!apiKey) return;

    const baseUrl = normalizeBaseUrl(
      typeof item.baseUrl === 'string' && item.baseUrl.trim()
        ? item.baseUrl
        : DEFAULT_BASE_URL,
    );
    if (!baseUrl) return;

    const rawName = typeof item.name === 'string' ? item.name.trim() : '';
    const name = rawName || `${source === 'env-custom' ? 'Env-Custom' : 'Custom'}-${index + 1}`;
    const modelOverride =
      typeof item.modelOverride === 'string' ? item.modelOverride.trim() : '';

    slots.push({
      name,
      baseUrl,
      apiKey,
      modelOverride,
      source,
    });
  });
  return slots;
}

/**
 * Decrypts an AES-256-GCM ENCRYPTED_ROUTER_CONFIG bundle using VAULT_PASSPHRASE.
 * Compatible byte-for-byte with browser Web Crypto AES-256-GCM + PBKDF2-SHA256.
 */
export async function decryptEncryptedEnvConfig(encryptedConfigStr, passphrase) {
  if (typeof encryptedConfigStr !== 'string' || !encryptedConfigStr.trim()) return null;
  if (typeof passphrase !== 'string' || !passphrase) return null;

  let envelope;
  try {
    envelope = JSON.parse(encryptedConfigStr.trim());
  } catch {
    return null;
  }

  if (!envelope || typeof envelope !== 'object' || !envelope.ct || !envelope.iv || !envelope.salt) {
    return null;
  }

  try {
    const cryptoApi = globalThis.crypto;
    if (!cryptoApi?.subtle) return null;

    const salt = new Uint8Array(Buffer.from(envelope.salt, 'base64'));
    const iv = new Uint8Array(Buffer.from(envelope.iv, 'base64'));
    const ct = new Uint8Array(Buffer.from(envelope.ct, 'base64'));
    const iterations = Number(envelope.iter) || 100000;

    const baseKey = await cryptoApi.subtle.importKey(
      'raw',
      new TextEncoder().encode(passphrase),
      { name: 'PBKDF2' },
      false,
      ['deriveKey'],
    );

    const aesKey = await cryptoApi.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt,
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    );

    const plainBuffer = await cryptoApi.subtle.decrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      ct,
    );
    const parsed = JSON.parse(new TextDecoder('utf-8').decode(plainBuffer));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Merges plain env variables with decrypted ENCRYPTED_ROUTER_CONFIG if present.
 */
export async function resolveEffectiveEnv(env = process.env) {
  const baseEnv = { ...(env || {}) };
  const encryptedRaw =
    typeof baseEnv.ENCRYPTED_ROUTER_CONFIG === 'string'
      ? baseEnv.ENCRYPTED_ROUTER_CONFIG.trim()
      : '';
  const vaultPass =
    typeof baseEnv.VAULT_PASSPHRASE === 'string' ? baseEnv.VAULT_PASSPHRASE : '';

  if (!encryptedRaw || !vaultPass) {
    return baseEnv;
  }

  const decrypted = await decryptEncryptedEnvConfig(encryptedRaw, vaultPass);
  if (!decrypted) {
    return baseEnv;
  }

  if (!baseEnv.ROUTER_MASTER_KEY && typeof decrypted.routerMasterKey === 'string' && decrypted.routerMasterKey.trim()) {
    baseEnv.ROUTER_MASTER_KEY = decrypted.routerMasterKey.trim();
  }

  if (Array.isArray(decrypted.yetaKeys)) {
    decrypted.yetaKeys.forEach((item, idx) => {
      if (!item || item.enabled === false || !item.apiKey) return;
      const envKey = `YETA_KEY_VAULT_${idx + 1}`;
      if (!baseEnv[envKey]) {
        baseEnv[envKey] = String(item.apiKey).trim();
      }
    });
  }

  if (Array.isArray(decrypted.customKeys) && decrypted.customKeys.length > 0) {
    let existingCustom = [];
    if (baseEnv.CUSTOM_KEYS_JSON) {
      try {
        const parsed = JSON.parse(baseEnv.CUSTOM_KEYS_JSON);
        if (Array.isArray(parsed)) existingCustom = parsed;
      } catch {
        existingCustom = [];
      }
    }
    baseEnv.CUSTOM_KEYS_JSON = JSON.stringify([...existingCustom, ...decrypted.customKeys]);
  }

  return baseEnv;
}

let cachedFirebaseConfig = null;

export function loadFirebaseConfigSafely(env = process.env) {
  const envProjectId = typeof env?.FIREBASE_PROJECT_ID === 'string' ? env.FIREBASE_PROJECT_ID.trim() : '';
  const envApiKey = typeof env?.FIREBASE_WEB_API_KEY === 'string' ? env.FIREBASE_WEB_API_KEY.trim() : '';
  const envDatabaseId =
    typeof env?.FIREBASE_DATABASE_ID === 'string' ? env.FIREBASE_DATABASE_ID.trim() : '';

  if (envProjectId && envApiKey) {
    return {
      projectId: envProjectId,
      apiKey: envApiKey,
      firestoreDatabaseId: envDatabaseId || '(default)',
    };
  }

  if (cachedFirebaseConfig) {
    return cachedFirebaseConfig;
  }

  const candidatePaths = [];
  try {
    if (typeof import.meta !== 'undefined' && typeof import.meta.url === 'string' && import.meta.url) {
      candidatePaths.push(new URL('../../firebase-applet-config.json', import.meta.url));
      candidatePaths.push(new URL('../../public/firebase-applet-config.json', import.meta.url));
    }
  } catch {
    // Ignore if bundled to CommonJS
  }
  candidatePaths.push(
    path.resolve(process.cwd(), 'firebase-applet-config.json'),
    path.resolve(process.cwd(), 'public', 'firebase-applet-config.json'),
    '/var/task/firebase-applet-config.json',
    '/var/task/public/firebase-applet-config.json',
  );

  for (const candidate of candidatePaths) {
    try {
      const raw = fs.readFileSync(candidate, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && parsed.projectId && parsed.apiKey) {
        cachedFirebaseConfig = {
          projectId: String(parsed.projectId).trim(),
          apiKey: String(parsed.apiKey).trim(),
          firestoreDatabaseId: String(parsed.firestoreDatabaseId || '(default)').trim() || '(default)',
        };
        return cachedFirebaseConfig;
      }
    } catch {
      // Try next candidate path
    }
  }

  return { projectId: '', apiKey: '', firestoreDatabaseId: '(default)' };
}

export function deriveGatewayPoolIdServer(routerMasterKey) {
  const cleanKey = String(routerMasterKey || '').trim();
  if (!cleanKey) return '';
  return crypto.createHash('sha256').update(`mighty-gateway-id:${cleanKey}`).digest('hex');
}

export async function verifyFirebaseIdTokenServer(idToken, { apiKey, fetchImpl = fetch } = {}) {
  const cleanToken = String(idToken || '').trim();
  const cleanApiKey = String(apiKey || '').trim();
  if (!cleanToken || !cleanApiKey) return null;

  try {
    const res = await fetchImpl(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(cleanApiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ idToken: cleanToken }),
      },
    );
    if (!res.ok) return null;
    const data = await res.json();
    const user = Array.isArray(data?.users) ? data.users[0] : null;
    if (!user?.localId) return null;
    return {
      uid: String(user.localId),
      email: String(user.email || ''),
    };
  } catch {
    return null;
  }
}

function normalizeSyncedGatewayBundle(uid, body = {}) {
  const safeUid = String(uid || '').trim().slice(0, 128);
  const routerMasterKey =
    typeof body.routerMasterKey === 'string' ? body.routerMasterKey.trim().slice(0, 256) : '';

  const yetaKeys = Array.isArray(body.yetaKeys)
    ? body.yetaKeys
        .filter((item) => item && item.enabled !== false && typeof item.apiKey === 'string' && item.apiKey.trim())
        .slice(0, 100)
        .map((item, idx) => ({
          name: String(item.name || `YETA_KEY_${idx + 1}`).trim().slice(0, 80),
          apiKey: item.apiKey.trim(),
          enabled: true,
        }))
    : [];

  const customKeys = Array.isArray(body.customKeys)
    ? body.customKeys
        .filter((item) => item && item.enabled !== false && typeof item.apiKey === 'string' && item.apiKey.trim())
        .slice(0, 100)
        .map((item, idx) => {
          const baseUrl = normalizeBaseUrl(item.baseUrl || DEFAULT_BASE_URL);
          if (!baseUrl) return null;
          return {
            name: String(item.name || `Custom-${idx + 1}`).trim().slice(0, 80),
            baseUrl,
            apiKey: item.apiKey.trim(),
            modelOverride: typeof item.modelOverride === 'string' ? item.modelOverride.trim().slice(0, 120) : '',
            enabled: true,
          };
        })
        .filter(Boolean)
    : [];

  return {
    uid: safeUid,
    routerMasterKey,
    yetaKeys,
    customKeys,
    updatedAt: Number(body.updatedAt) || Date.now(),
  };
}

function mergeBundleIntoEnv(baseEnv, bundle) {
  const nextEnv = { ...(baseEnv || {}) };
  if (bundle.routerMasterKey && !nextEnv.ROUTER_MASTER_KEY) {
    nextEnv.ROUTER_MASTER_KEY = bundle.routerMasterKey;
  }
  bundle.yetaKeys.forEach((item, idx) => {
    const keyName = `YETA_KEY_CLOUD_${idx + 1}`;
    if (!nextEnv[keyName]) {
      nextEnv[keyName] = item.apiKey;
    }
  });
  if (bundle.customKeys.length > 0) {
    let existing = [];
    if (typeof nextEnv.CUSTOM_KEYS_JSON === 'string' && nextEnv.CUSTOM_KEYS_JSON.trim()) {
      try {
        const parsed = JSON.parse(nextEnv.CUSTOM_KEYS_JSON);
        if (Array.isArray(parsed)) existing = parsed;
      } catch {
        existing = [];
      }
    }
    nextEnv.CUSTOM_KEYS_JSON = JSON.stringify([...existing, ...bundle.customKeys]);
  }
  return nextEnv;
}

function hasAnyEnvKeys(env = {}) {
  if (Object.keys(env).some((k) => /^YETA_KEY_/i.test(k) && String(env[k] || '').trim())) {
    return true;
  }
  return typeof env.CUSTOM_KEYS_JSON === 'string' && Boolean(env.CUSTOM_KEYS_JSON.trim());
}

function safeTimingEqual(aStr, bStr) {
  const a = Buffer.from(String(aStr || ''), 'utf8');
  const b = Buffer.from(String(bStr || ''), 'utf8');
  if (a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function resolveRuntimeCacheEnv(baseEnv, authHeader = '') {
  if (runtimeGatewayPools.size === 0) return { ...(baseEnv || {}) };
  const now = Date.now();
  const entries = Array.from(runtimeGatewayPools.values()).filter(
    (entry) => !entry.cloudCachedAt || now - entry.cloudCachedAt < 30000,
  );
  if (entries.length === 0) return { ...(baseEnv || {}) };
  const match = typeof authHeader === 'string' ? authHeader.match(/^Bearer\s+(.+)$/i) : null;
  const bearerToken = match ? match[1].trim() : '';

  if (bearerToken) {
    const matched = entries.find(
      (entry) => entry.routerMasterKey && safeTimingEqual(bearerToken, entry.routerMasterKey),
    );
    if (matched) {
      return mergeBundleIntoEnv(baseEnv, matched);
    }
  }

  if (hasAnyEnvKeys(baseEnv)) {
    return { ...(baseEnv || {}) };
  }

  const openPools = entries
    .filter((entry) => !entry.routerMasterKey && (entry.yetaKeys.length > 0 || entry.customKeys.length > 0))
    .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));

  if (openPools.length > 0) {
    return mergeBundleIntoEnv(baseEnv, openPools[0]);
  }

  return { ...(baseEnv || {}) };
}

function extractFirestoreFieldValue(fieldObj) {
  if (!fieldObj || typeof fieldObj !== 'object') return undefined;
  if ('stringValue' in fieldObj) return String(fieldObj.stringValue);
  if ('integerValue' in fieldObj) return Number(fieldObj.integerValue);
  if ('doubleValue' in fieldObj) return Number(fieldObj.doubleValue);
  if ('booleanValue' in fieldObj) return Boolean(fieldObj.booleanValue);
  return undefined;
}

export async function fetchCloudGatewayPoolEnv({
  baseEnv = {},
  authHeader = '',
  fetchImpl = fetch,
} = {}) {
  const match = typeof authHeader === 'string' ? authHeader.match(/^Bearer\s+(.+)$/i) : null;
  const bearerToken = match ? match[1].trim() : '';
  if (!bearerToken) return null;

  const fbConfig = loadFirebaseConfigSafely(baseEnv);
  if (!fbConfig.projectId) return null;

  const poolId = deriveGatewayPoolIdServer(bearerToken);
  if (!poolId) return null;

  const dbId = fbConfig.firestoreDatabaseId || '(default)';
  const docUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    fbConfig.projectId,
  )}/databases/${encodeURIComponent(dbId)}/documents/gatewayPools/${poolId}`;

  try {
    const res = await fetchImpl(docUrl, { method: 'GET' });
    if (!res.ok) return null;
    const doc = await res.json();
    const fields = doc?.fields;
    if (!fields || typeof fields !== 'object') return null;

    const envelope = {
      v: extractFirestoreFieldValue(fields.v) || 1,
      alg: extractFirestoreFieldValue(fields.alg) || 'AES-256-GCM',
      kdf: extractFirestoreFieldValue(fields.kdf) || 'PBKDF2-SHA256',
      iter: extractFirestoreFieldValue(fields.iter) || 100000,
      salt: extractFirestoreFieldValue(fields.salt) || '',
      iv: extractFirestoreFieldValue(fields.iv) || '',
      ct: extractFirestoreFieldValue(fields.ct) || '',
    };

    const decrypted = await decryptEncryptedEnvConfig(JSON.stringify(envelope), bearerToken);
    if (!decrypted) return null;

    const bundle = normalizeSyncedGatewayBundle(
      extractFirestoreFieldValue(fields.ownerId) || `cloud_${poolId.slice(0, 12)}`,
      decrypted,
    );
    if (!bundle.routerMasterKey) {
      bundle.routerMasterKey = bearerToken;
    }
    bundle.cloudCachedAt = Date.now();
    runtimeGatewayPools.set(bundle.uid, bundle);
    return mergeBundleIntoEnv(baseEnv, bundle);
  } catch {
    return null;
  }
}

export async function fetchCloudGatewayPublicFlag({ baseEnv = {}, fetchImpl = fetch } = {}) {
  const now = Date.now();
  if (runtimeGatewayPublicFlag.checkedAt > 0 && now - runtimeGatewayPublicFlag.checkedAt < 15000) {
    return runtimeGatewayPublicFlag.masterKeyRequired;
  }

  const fbConfig = loadFirebaseConfigSafely(baseEnv);
  if (!fbConfig.projectId) return false;

  const dbId = fbConfig.firestoreDatabaseId || '(default)';
  const flagUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    fbConfig.projectId,
  )}/databases/${encodeURIComponent(dbId)}/documents/gatewayConfig/public`;

  try {
    const res = await fetchImpl(flagUrl, { method: 'GET' });
    if (!res.ok) {
      runtimeGatewayPublicFlag = { masterKeyRequired: false, checkedAt: now };
      return false;
    }
    const doc = await res.json();
    const required = Boolean(extractFirestoreFieldValue(doc?.fields?.masterKeyRequired));
    runtimeGatewayPublicFlag = { masterKeyRequired: required, checkedAt: now };
    return required;
  } catch {
    return false;
  }
}

/**
 * Combines key slots from 3 sources:
 * 1) Dynamic YETA_KEY_* environment variables
 * 2) CUSTOM_KEYS_JSON environment variable
 * 3) Base64 UTF-8 X-Custom-Keys request header
 */
export function buildKeyPool({ env = process.env, customKeysHeader = '', testOnlyCustom = false } = {}) {
  const headerSlots = decodeCustomKeysHeader(customKeysHeader);
  if (testOnlyCustom) {
    return headerSlots;
  }

  const yetaEnvKeys = Object.keys(env || {})
    .filter((k) => /^YETA_KEY_/i.test(k))
    .sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));

  const envYetaSlots = [];
  for (const keyName of yetaEnvKeys) {
    const apiKey = typeof env[keyName] === 'string' ? env[keyName].trim() : '';
    if (!apiKey) continue;
    envYetaSlots.push({
      name: keyName,
      baseUrl: DEFAULT_BASE_URL,
      apiKey,
      modelOverride: '',
      source: 'env-yeta',
    });
  }

  let envCustomSlots = [];
  const rawCustomJson = typeof env?.CUSTOM_KEYS_JSON === 'string' ? env.CUSTOM_KEYS_JSON.trim() : '';
  if (rawCustomJson) {
    try {
      const parsed = JSON.parse(rawCustomJson);
      envCustomSlots = normalizeKeyEntries(parsed, 'env-custom');
    } catch {
      envCustomSlots = [];
    }
  }

  return [...envYetaSlots, ...envCustomSlots, ...headerSlots];
}

/**
 * Fisher-Yates shuffle returning a new array copy so quota load is evenly distributed.
 */
export function shufflePool(pool, rng = Math.random) {
  const copy = [...pool];
  for (let i = copy.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

/**
 * Validates Authorization Bearer token against ROUTER_MASTER_KEY if configured.
 */
export function isAuthorizedRequest(authHeader, env = process.env) {
  const masterKey = typeof env?.ROUTER_MASTER_KEY === 'string' ? env.ROUTER_MASTER_KEY.trim() : '';
  if (!masterKey) return true;
  if (typeof authHeader !== 'string') return false;

  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) return false;
  const token = match[1].trim();

  const a = Buffer.from(token, 'utf-8');
  const b = Buffer.from(masterKey, 'utf-8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Extracts OpenAI-compatible subpath (/chat/completions or /models) from incoming URL.
 */
export function extractSubpath(urlString, method = 'POST') {
  try {
    const parsed = new URL(urlString, 'http://localhost');
    const explicitEndpoint = parsed.searchParams.get('endpoint');
    if (explicitEndpoint === 'gateway/sync') return '/gateway/sync';
    if (explicitEndpoint === 'status') return '/status';
    if (explicitEndpoint === 'models') return '/models';
    if (explicitEndpoint === 'chat/completions') return '/chat/completions';

    const pathname = parsed.pathname.replace(/\/+$/, '') || '/';

    if (pathname.endsWith('/gateway/sync')) {
      return '/gateway/sync';
    }
    if (pathname.endsWith('/status') || pathname.endsWith('/dashboard-status')) {
      return '/status';
    }
    if (pathname.endsWith('/models')) {
      return '/models';
    }
    if (pathname.endsWith('/chat/completions')) {
      return '/chat/completions';
    }
    if (pathname.startsWith('/v1/')) {
      return pathname.slice(3);
    }
    if (pathname.startsWith('/.netlify/functions/chat/')) {
      return pathname.slice('/.netlify/functions/chat'.length);
    }

    return method.toUpperCase() === 'GET' ? '/models' : '/chat/completions';
  } catch {
    return method.toUpperCase() === 'GET' ? '/models' : '/chat/completions';
  }
}

/**
 * Determines whether an upstream HTTP error status should trigger failover to the next slot.
 * 400 Bad Request returns immediately without wasting attempts on other slots.
 */
export function shouldFailoverStatus(status) {
  if (status === 400) return false;
  if (status === 401 || status === 402 || status === 403 || status === 404 || status === 429) {
    return true;
  }
  if (status >= 500) return true;
  return false;
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function parseErrorTextSafely(rawText) {
  if (!rawText) return { message: 'Empty upstream error response', parsed: null };
  try {
    const parsed = JSON.parse(rawText);
    const message =
      parsed?.error?.message ||
      parsed?.message ||
      parsed?.error ||
      rawText;
    return {
      message: typeof message === 'string' ? message : JSON.stringify(message),
      parsed,
    };
  } catch {
    return { message: rawText.slice(0, 500), parsed: null };
  }
}

/**
 * Core request handler testable with custom env & fetchImpl.
 */
export async function handleRouterRequest(req, { env = process.env, fetchImpl = fetch, rng = Math.random } = {}) {
  const method = (req.method || 'GET').toUpperCase();

  if (method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: CORS_HEADERS,
    });
  }

  const subpath = extractSubpath(req.url, method);
  const authHeader = req.headers.get('authorization') || '';

  if (subpath === '/gateway/sync') {
    if (method !== 'POST') {
      return jsonResponse(
        {
          ok: false,
          error: 'Method not allowed. Gunakan POST untuk /api/gateway/sync.',
        },
        405,
      );
    }

    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    const idToken = match ? match[1].trim() : '';
    if (!idToken) {
      return jsonResponse({ ok: false, error: 'Missing Firebase ID token.' }, 401);
    }

    const fbConfig = loadFirebaseConfigSafely(env);
    const verifiedUser = await verifyFirebaseIdTokenServer(idToken, {
      apiKey: fbConfig.apiKey,
      fetchImpl,
    });
    if (!verifiedUser) {
      return jsonResponse({ ok: false, error: 'Invalid or expired Firebase ID token.' }, 401);
    }

    let parsed = {};
    try {
      const rawText = await req.text();
      parsed = rawText.trim() ? JSON.parse(rawText) : {};
    } catch {
      return jsonResponse({ ok: false, error: 'Invalid JSON body.' }, 400);
    }

    const saved = normalizeSyncedGatewayBundle(verifiedUser.uid, parsed);
    runtimeGatewayPools.set(saved.uid, saved);
    const activeSlotsCount = saved.yetaKeys.length + saved.customKeys.length;

    return jsonResponse({
      ok: true,
      uid: verifiedUser.uid,
      runtime: 'netlify',
      activeSlotsCount,
      masterKeyConfigured: Boolean(saved.routerMasterKey),
      durableSync: Boolean(saved.routerMasterKey),
    });
  }

  let effectiveEnv = await resolveEffectiveEnv(env);
  effectiveEnv = resolveRuntimeCacheEnv(effectiveEnv, authHeader);

  const customKeysHeader = req.headers.get('x-custom-keys') || '';
  const testOnlyCustom = (req.headers.get('x-test-only-custom') || '').toLowerCase() === 'true';

  if (
    !testOnlyCustom &&
    !hasAnyEnvKeys(effectiveEnv) &&
    !effectiveEnv.ROUTER_MASTER_KEY
  ) {
    if (/^Bearer\s+.+/i.test(authHeader)) {
      const cloudEnv = await fetchCloudGatewayPoolEnv({
        baseEnv: effectiveEnv,
        authHeader,
        fetchImpl,
      });
      if (cloudEnv) {
        effectiveEnv = cloudEnv;
      }
    }

    if (!effectiveEnv.ROUTER_MASTER_KEY && !hasAnyEnvKeys(effectiveEnv)) {
      const masterRequired = await fetchCloudGatewayPublicFlag({
        baseEnv: effectiveEnv,
        fetchImpl,
      });
      if (masterRequired) {
        return jsonResponse(
          {
            error: {
              message: 'Unauthorized: Router Master Key tidak valid atau tidak disertakan.',
              type: 'authentication_error',
              code: 'invalid_api_key',
            },
          },
          401,
        );
      }
    }
  }

  if (!isAuthorizedRequest(authHeader, effectiveEnv)) {
    return jsonResponse(
      {
        error: {
          message: 'Unauthorized: Router Master Key tidak valid atau tidak disertakan.',
          type: 'authentication_error',
          code: 'invalid_api_key',
        },
      },
      401,
    );
  }

  if (subpath === '/status') {
    if (method !== 'GET') {
      return jsonResponse(
        {
          error: {
            message: 'Method not allowed for /v1/status. Gunakan GET.',
            type: 'invalid_request_error',
            code: 'method_not_allowed',
          },
        },
        405,
      );
    }

    const serverPool = buildKeyPool({ env: effectiveEnv, customKeysHeader, testOnlyCustom });
    const serverOnlyPool = serverPool.filter((s) => s.source !== 'header-custom');
    return jsonResponse({
      ok: true,
      routerVersion: '1.0.0',
      masterKeyConfigured: Boolean(effectiveEnv?.ROUTER_MASTER_KEY?.trim()),
      defaultBaseUrl: DEFAULT_BASE_URL,
      totalSlots: serverPool.length,
      serverPoolCount: serverOnlyPool.length,
      lastModelUsed: runtimeTelemetry.lastModelUsed,
      lastSlotUsed: runtimeTelemetry.lastSlotUsed,
      lastResponseAt: runtimeTelemetry.lastResponseAt,
      totalRequests: runtimeTelemetry.totalRequests,
      totalTokens: runtimeTelemetry.totalTokens,
      slots: serverPool.map((slot) => {
        const stats = runtimeTelemetry.slotStats.get(slot.name) || null;
        return {
          name: slot.name,
          source: slot.source,
          baseUrl: slot.baseUrl,
          modelOverride: slot.modelOverride || '',
          maskedKey: maskSecretKey(slot.apiKey),
          requestsCount: stats?.requestsCount || 0,
          tokensUsed: stats?.tokensUsed || 0,
          lastStatus: stats?.lastStatus ?? null,
          lastError: stats?.lastError || '',
          exhausted: Boolean(stats?.exhausted),
          lastModel: stats?.lastModel || '',
          lastUsedAt: stats?.lastUsedAt || '',
        };
      }),
      connectedClients: Array.from(runtimeTelemetry.connectedClients.values()),
    });
  }

  if (subpath === '/models' && method !== 'GET') {
    return jsonResponse(
      {
        error: {
          message: 'Method not allowed for /v1/models. Gunakan GET.',
          type: 'invalid_request_error',
          code: 'method_not_allowed',
        },
      },
      405,
    );
  }

  if (subpath === '/chat/completions' && method !== 'POST') {
    return jsonResponse(
      {
        error: {
          message: 'Method not allowed for /v1/chat/completions. Gunakan POST.',
          type: 'invalid_request_error',
          code: 'method_not_allowed',
        },
      },
      405,
    );
  }

  let parsedBody = null;
  if (method === 'POST') {
    let rawBody = '';
    try {
      rawBody = await req.text();
    } catch {
      return jsonResponse(
        {
          error: {
            message: 'Gagal membaca request body.',
            type: 'invalid_request_error',
            code: 'invalid_body',
          },
        },
        400,
      );
    }

    if (!rawBody.trim()) {
      return jsonResponse(
        {
          error: {
            message: 'Request body JSON tidak boleh kosong.',
            type: 'invalid_request_error',
            code: 'empty_body',
          },
        },
        400,
      );
    }

    try {
      parsedBody = JSON.parse(rawBody);
    } catch {
      return jsonResponse(
        {
          error: {
            message: 'Format JSON pada request body tidak valid.',
            type: 'invalid_request_error',
            code: 'invalid_json',
          },
        },
        400,
      );
    }

    if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
      return jsonResponse(
        {
          error: {
            message: 'Request body harus berupa objek JSON.',
            type: 'invalid_request_error',
            code: 'invalid_json_object',
          },
        },
        400,
      );
    }
  }

  const rawPool = buildKeyPool({ env: effectiveEnv, customKeysHeader, testOnlyCustom });

  if (rawPool.length === 0) {
    return jsonResponse(
      {
        error: {
          message:
            'Tidak ada API Key aktif yang tersedia di server gateway. Buka dashboard Mighty AI Router pada URL ini dan pastikan API Key aktif sudah tersinkron, atau konfigurasi YETA_KEY_1 / CUSTOM_KEYS_JSON / ENCRYPTED_ROUTER_CONFIG.',
          type: 'configuration_error',
          code: 'no_active_keys',
        },
      },
      400,
      {
        'X-Router-Key-Slot': 'none',
        'X-Router-Attempts': '0',
      },
    );
  }

  const clientInfo = extractClientAppInfo(req);
  const requestedModel = typeof parsedBody?.model === 'string' ? parsedBody.model.trim() : '';

  const shuffledPool = shufflePool(rawPool, rng);
  let attempts = 0;
  let lastStatus = 502;
  let lastSlotName = shuffledPool[0]?.name || 'none';
  const attemptErrors = [];

  for (const slot of shuffledPool) {
    attempts += 1;
    lastSlotName = slot.name;
    const upstreamUrl = `${slot.baseUrl}${subpath}`;

    const upstreamHeaders = {
      Authorization: `Bearer ${slot.apiKey}`,
      Accept: 'application/json, text/event-stream',
    };

    const fetchOptions = {
      method,
      headers: upstreamHeaders,
    };

    const effectiveModelForSlot =
      subpath === '/chat/completions' && slot.modelOverride ? slot.modelOverride : requestedModel;

    if (method === 'POST') {
      upstreamHeaders['Content-Type'] = 'application/json';
      const payloadForSlot = { ...parsedBody };
      if (subpath === '/chat/completions' && slot.modelOverride) {
        payloadForSlot.model = slot.modelOverride;
      }
      fetchOptions.body = JSON.stringify(payloadForSlot);
    }

    try {
      const upstreamRes = await fetchImpl(upstreamUrl, fetchOptions);
      const slotHeader = sanitizeHeaderValue(slot.name, 'slot');

      if (upstreamRes.ok) {
        const contentType =
          upstreamRes.headers.get('content-type') || 'application/json; charset=utf-8';
        const isSse = contentType.toLowerCase().includes('text/event-stream');
        const responseHeaders = {
          'Content-Type': contentType,
          ...CORS_HEADERS,
          'X-Router-Key-Slot': slotHeader,
          'X-Router-Attempts': String(attempts),
        };

        runtimeTelemetry.totalRequests += 1;
        runtimeTelemetry.lastSlotUsed = slot.name;
        runtimeTelemetry.lastResponseAt = new Date().toISOString();
        if (effectiveModelForSlot) {
          runtimeTelemetry.lastModelUsed = effectiveModelForSlot;
        }

        if (isSse) {
          responseHeaders['Cache-Control'] = 'no-cache, no-transform';
          updateSlotTelemetry(slot.name, {
            incrementRequest: true,
            lastStatus: upstreamRes.status,
            lastError: '',
            exhausted: false,
            lastModel: effectiveModelForSlot,
          });
          recordClientAppRequest(clientInfo, { model: effectiveModelForSlot, tokens: 0 });
          return new Response(upstreamRes.body, {
            status: upstreamRes.status,
            headers: responseHeaders,
          });
        }

        const okBodyText = await upstreamRes.text();
        let totalTokens = 0;
        let resolvedModel = effectiveModelForSlot;
        try {
          const parsedOk = JSON.parse(okBodyText);
          totalTokens = Number(parsedOk?.usage?.total_tokens) || 0;
          if (typeof parsedOk?.model === 'string' && parsedOk.model.trim()) {
            resolvedModel = parsedOk.model.trim();
            runtimeTelemetry.lastModelUsed = resolvedModel;
          }
        } catch {
          // Non-JSON response body
        }

        runtimeTelemetry.totalTokens += totalTokens;
        updateSlotTelemetry(slot.name, {
          incrementRequest: true,
          addTokens: totalTokens,
          lastStatus: upstreamRes.status,
          lastError: '',
          exhausted: false,
          lastModel: resolvedModel,
        });
        recordClientAppRequest(clientInfo, { model: resolvedModel, tokens: totalTokens });

        return new Response(okBodyText, {
          status: upstreamRes.status,
          headers: responseHeaders,
        });
      }

      const rawErrorText = await upstreamRes.text();
      const { message, parsed } = parseErrorTextSafely(rawErrorText);
      lastStatus = upstreamRes.status;
      const quotaExhausted = isQuotaExhaustedError(upstreamRes.status, message);

      updateSlotTelemetry(slot.name, {
        incrementRequest: true,
        lastStatus: upstreamRes.status,
        lastError: message,
        exhausted: quotaExhausted,
        lastModel: effectiveModelForSlot,
      });

      if (upstreamRes.status === 400) {
        recordClientAppRequest(clientInfo, { model: effectiveModelForSlot, tokens: 0 });
        return jsonResponse(
          parsed || {
            error: {
              message,
              type: 'bad_request',
              code: 'upstream_400',
            },
          },
          400,
          {
            'X-Router-Key-Slot': slotHeader,
            'X-Router-Attempts': String(attempts),
          },
        );
      }

      attemptErrors.push({
        slot: slot.name,
        status: upstreamRes.status,
        message,
        exhausted: quotaExhausted,
      });

      if (!shouldFailoverStatus(upstreamRes.status)) {
        return jsonResponse(
          parsed || {
            error: {
              message,
              type: 'upstream_error',
              code: `upstream_${upstreamRes.status}`,
            },
          },
          upstreamRes.status,
          {
            'X-Router-Key-Slot': slotHeader,
            'X-Router-Attempts': String(attempts),
          },
        );
      }
    } catch (err) {
      lastStatus = 502;
      attemptErrors.push({
        slot: slot.name,
        status: 502,
        message: err instanceof Error ? err.message : 'Network error saat menghubungi upstream',
      });
    }
  }

  return jsonResponse(
    {
      error: {
        message: `Semua ${attempts} slot API Key gagal melayani request. Error terakhir: ${
          attemptErrors[attemptErrors.length - 1]?.message || 'Unknown upstream error'
        }`,
        type: 'upstream_exhausted',
        code: 'all_slots_failed',
        attempts,
        details: attemptErrors,
      },
    },
    lastStatus >= 400 ? lastStatus : 502,
    {
      'X-Router-Key-Slot': sanitizeHeaderValue(lastSlotName, 'none'),
      'X-Router-Attempts': String(attempts),
    },
  );
}

export default async function chatFunction(req) {
  return handleRouterRequest(req);
}
