import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_BASE_URL, normalizeBaseUrl } from './netlify/functions/chat.mjs';

function deriveAesKey(secret) {
  return crypto.createHash('sha256').update(String(secret || 'mighty-ai-router-default-secret')).digest();
}

export function encryptGatewayStoreMap(storeMap, secret) {
  const entries = Array.from(storeMap.values());
  const plaintext = JSON.stringify({ v: 1, entries });
  const key = deriveAesKey(secret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    v: 1,
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ct: encrypted.toString('base64'),
  });
}

export function decryptGatewayStoreMap(rawSerialized, secret) {
  const map = new Map();
  if (typeof rawSerialized !== 'string' || !rawSerialized.trim()) return map;
  try {
    const parsed = JSON.parse(rawSerialized);
    if (!parsed || !parsed.iv || !parsed.tag || !parsed.ct) return map;
    const key = deriveAesKey(secret);
    const iv = Buffer.from(parsed.iv, 'base64');
    const tag = Buffer.from(parsed.tag, 'base64');
    const ct = Buffer.from(parsed.ct, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    const data = JSON.parse(plain);
    if (Array.isArray(data?.entries)) {
      for (const entry of data.entries) {
        if (entry && typeof entry.uid === 'string' && entry.uid) {
          map.set(entry.uid, normalizeSyncedGatewayPayload(entry.uid, entry));
        }
      }
    }
  } catch {
    return new Map();
  }
  return map;
}

export function normalizeSyncedGatewayPayload(uid, body = {}) {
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

function safeEqualStrings(aStr, bStr) {
  const a = Buffer.from(String(aStr || ''), 'utf8');
  const b = Buffer.from(String(bStr || ''), 'utf8');
  if (a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function mergePoolIntoEnv(baseEnv, entry) {
  const nextEnv = { ...(baseEnv || {}) };
  if (entry.routerMasterKey) {
    nextEnv.ROUTER_MASTER_KEY = entry.routerMasterKey;
  }
  entry.yetaKeys.forEach((item, idx) => {
    const keyName = `YETA_KEY_GW_${idx + 1}`;
    if (!nextEnv[keyName]) {
      nextEnv[keyName] = item.apiKey;
    }
  });
  if (entry.customKeys.length > 0) {
    let existing = [];
    if (typeof nextEnv.CUSTOM_KEYS_JSON === 'string' && nextEnv.CUSTOM_KEYS_JSON.trim()) {
      try {
        const parsed = JSON.parse(nextEnv.CUSTOM_KEYS_JSON);
        if (Array.isArray(parsed)) existing = parsed;
      } catch {
        existing = [];
      }
    }
    nextEnv.CUSTOM_KEYS_JSON = JSON.stringify([...existing, ...entry.customKeys]);
  }
  return nextEnv;
}

function hasEnvConfiguredKeys(env = {}) {
  if (Object.keys(env).some((k) => /^YETA_KEY_/i.test(k) && String(env[k] || '').trim())) {
    return true;
  }
  if (typeof env.CUSTOM_KEYS_JSON === 'string' && env.CUSTOM_KEYS_JSON.trim()) {
    return true;
  }
  if (
    typeof env.ENCRYPTED_ROUTER_CONFIG === 'string' &&
    env.ENCRYPTED_ROUTER_CONFIG.trim() &&
    typeof env.VAULT_PASSPHRASE === 'string' &&
    env.VAULT_PASSPHRASE
  ) {
    return true;
  }
  return false;
}

/**
 * Resolves the effective environment variables for an incoming router request
 * by matching Authorization Bearer token against synced per-account Master Keys,
 * or falling back to open (no-Master-Key) synced pools when env vars are absent.
 */
export function resolveGatewayEnvForRequest({ baseEnv = process.env, authHeader = '', storeMap = new Map() } = {}) {
  const entries = Array.from(storeMap.values());
  if (entries.length === 0) {
    return { ...(baseEnv || {}) };
  }

  const match = typeof authHeader === 'string' ? authHeader.match(/^Bearer\s+(.+)$/i) : null;
  const bearerToken = match ? match[1].trim() : '';

  if (bearerToken) {
    const matchedEntry = entries.find(
      (entry) => entry.routerMasterKey && safeEqualStrings(bearerToken, entry.routerMasterKey),
    );
    if (matchedEntry) {
      return mergePoolIntoEnv(baseEnv, matchedEntry);
    }
  }

  // If process.env already defines keys directly, honor baseEnv first
  if (hasEnvConfiguredKeys(baseEnv)) {
    return { ...(baseEnv || {}) };
  }

  // Look for the most recently updated synced pool that does not require a Master Key
  const openPools = entries
    .filter((entry) => !entry.routerMasterKey && (entry.yetaKeys.length > 0 || entry.customKeys.length > 0))
    .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));

  if (openPools.length > 0) {
    return mergePoolIntoEnv(baseEnv, openPools[0]);
  }

  // If all synced pools require a Router Master Key and bearer didn't match,
  // enforce 401 Unauthorized rather than leaking keys or returning no_active_keys.
  const protectedPool = entries.find((entry) => Boolean(entry.routerMasterKey));
  if (protectedPool && !baseEnv?.ROUTER_MASTER_KEY) {
    return {
      ...(baseEnv || {}),
      ROUTER_MASTER_KEY: protectedPool.routerMasterKey,
    };
  }

  return { ...(baseEnv || {}) };
}

export class ServerGatewayStore {
  constructor({ cacheFilePath, secret }) {
    this.cacheFilePath = cacheFilePath;
    this.secret = secret;
    this.poolsByUid = new Map();
    this.loadFromDisk();
  }

  loadFromDisk() {
    try {
      if (!this.cacheFilePath || !fs.existsSync(this.cacheFilePath)) return;
      const raw = fs.readFileSync(this.cacheFilePath, 'utf8');
      this.poolsByUid = decryptGatewayStoreMap(raw, this.secret);
    } catch {
      this.poolsByUid = new Map();
    }
  }

  saveToDisk() {
    try {
      if (!this.cacheFilePath) return;
      const dir = path.dirname(this.cacheFilePath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      const encrypted = encryptGatewayStoreMap(this.poolsByUid, this.secret);
      fs.writeFileSync(this.cacheFilePath, encrypted, { encoding: 'utf8', mode: 0o600 });
    } catch (err) {
      console.warn('Could not persist gateway runtime cache:', err);
    }
  }

  upsertUserPool(uid, payload) {
    const normalized = normalizeSyncedGatewayPayload(uid, payload);
    this.poolsByUid.set(normalized.uid, normalized);
    this.saveToDisk();
    return normalized;
  }

  resolveEnvForRequest(baseEnv, authHeader) {
    return resolveGatewayEnvForRequest({
      baseEnv,
      authHeader,
      storeMap: this.poolsByUid,
    });
  }
}
