import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CORS_HEADERS,
  normalizeBaseUrl,
  sanitizeHeaderValue,
  decodeCustomKeysHeader,
  buildKeyPool,
  shufflePool,
  isAuthorizedRequest,
  extractSubpath,
  shouldFailoverStatus,
  handleRouterRequest,
  decryptEncryptedEnvConfig,
  resolveEffectiveEnv,
  resetRuntimeTelemetry,
  resetRuntimeGatewayPools,
  deriveGatewayPoolIdServer,
} from '../netlify/functions/chat.mjs';
import {
  normalizeBaseUrl as clientNormalizeBaseUrl,
  validateCustomKeyInput,
  validateYetaKeyInput,
  parseCustomKeysJsonInput,
  encryptVaultData,
  decryptVaultData,
  formatCipherPreview,
  buildPlainEnvExport,
  encodeCustomKeysBase64,
  decodeCustomKeysBase64,
  escapeHtml,
  parseSseChunkBuffer,
  buildExportJson,
  isQuotaExhaustedError,
  computeDashboardMetrics,
  applyUsageToVaultKey,
  validateConnectedAppInput,
  mergeConnectedApps,
  OperationType,
  validateSignUpInput,
  validateLoginInput,
  mapFirebaseAuthError,
  getUserVaultStorageKey,
  getUserVaultModeStorageKey,
  getAccountDerivedPassphrase,
  buildFirestoreUserProfilePayload,
  createFirestoreErrorInfo,
  deriveGatewayPoolId,
} from '../public/router-utils.mjs';
import {
  ServerGatewayStore,
  encryptGatewayStoreMap,
  decryptGatewayStoreMap,
} from '../server-gateway-store.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

test('normalizeBaseUrl strips trailing slashes and validates protocol', () => {
  assert.equal(normalizeBaseUrl('https://platform.yeta.ai/v1///'), 'https://platform.yeta.ai/v1');
  assert.equal(normalizeBaseUrl('  https://api.example.com/v1/  '), 'https://api.example.com/v1');
  assert.equal(normalizeBaseUrl('ftp://invalid.example.com/v1'), null);
  assert.equal(normalizeBaseUrl('not-a-url'), null);
  assert.equal(clientNormalizeBaseUrl('https://platform.yeta.ai/v1/'), 'https://platform.yeta.ai/v1');
});

test('UTF-8 Base64 encoding and decoding handles emojis and non-ASCII cleanly', () => {
  const payload = [
    {
      name: 'Slot 🚀 Spesial — Café',
      baseUrl: 'https://platform.yeta.ai/v1/',
      apiKey: 'sk-test-key-αβγ-1234',
      modelOverride: 'gpt-4o-mini',
      enabled: true,
    },
  ];
  const encoded = encodeCustomKeysBase64(payload);
  // Must be pure ASCII so fetch() headers never throw ISO-8859-1 TypeError
  assert.equal(/^[\x20-\x7E]+$/.test(encoded), true);

  const clientDecoded = decodeCustomKeysBase64(encoded);
  assert.equal(clientDecoded[0].name, 'Slot 🚀 Spesial — Café');

  const backendDecoded = decodeCustomKeysHeader(encoded);
  assert.equal(backendDecoded.length, 1);
  assert.equal(backendDecoded[0].name, 'Slot 🚀 Spesial — Café');
  assert.equal(backendDecoded[0].baseUrl, 'https://platform.yeta.ai/v1');
  assert.equal(backendDecoded[0].apiKey, 'sk-test-key-αβγ-1234');

  // Corrupted Base64 must never throw
  assert.deepEqual(decodeCustomKeysHeader('%%%not-valid-base64%%%'), []);
});

test('sanitizeHeaderValue strips non-ASCII characters safely', () => {
  const sanitized = sanitizeHeaderValue('Slot 🚀 Spesial');
  assert.equal(/^[\x20-\x7E]+$/.test(sanitized), true);
  assert.equal(sanitizeHeaderValue('   ', 'fallback'), 'fallback');
});

test('buildKeyPool combines YETA_KEY_*, CUSTOM_KEYS_JSON, and X-Custom-Keys', () => {
  const env = {
    YETA_KEY_1: 'sk-yeta-1',
    YETA_KEY_12: 'sk-yeta-12',
    YETA_KEY_EMPTY: '   ',
    CUSTOM_KEYS_JSON: JSON.stringify([
      { name: 'EnvCustom', baseUrl: 'https://custom.env/v1/', apiKey: 'sk-env-c', modelOverride: 'm-1' },
      { name: 'DisabledEnv', baseUrl: 'https://custom.env/v1', apiKey: 'sk-disabled', enabled: false },
    ]),
  };
  const headerEncoded = encodeCustomKeysBase64([
    { name: 'HeaderSlot', baseUrl: 'https://header.ai/v1/', apiKey: 'sk-header', enabled: true },
  ]);

  const pool = buildKeyPool({ env, customKeysHeader: headerEncoded });
  assert.equal(pool.length, 4);
  assert.deepEqual(
    pool.map((s) => s.name),
    ['YETA_KEY_1', 'YETA_KEY_12', 'EnvCustom', 'HeaderSlot'],
  );
  assert.equal(pool[2].baseUrl, 'https://custom.env/v1');
  assert.equal(pool[3].baseUrl, 'https://header.ai/v1');

  const testOnlyPool = buildKeyPool({ env, customKeysHeader: headerEncoded, testOnlyCustom: true });
  assert.equal(testOnlyPool.length, 1);
  assert.equal(testOnlyPool[0].name, 'HeaderSlot');
});

test('shufflePool preserves elements without mutating input', () => {
  const original = [{ id: 1 }, { id: 2 }, { id: 3 }, { id: 4 }];
  const shuffled = shufflePool(original, () => 0.25);
  assert.equal(shuffled.length, original.length);
  assert.notEqual(shuffled, original);
  assert.deepEqual(
    shuffled.map((x) => x.id).sort(),
    [1, 2, 3, 4],
  );
});

test('isAuthorizedRequest enforces ROUTER_MASTER_KEY when configured', () => {
  assert.equal(isAuthorizedRequest('', {}), true);
  assert.equal(isAuthorizedRequest('', { ROUTER_MASTER_KEY: 'secret-123' }), false);
  assert.equal(isAuthorizedRequest('Bearer wrong', { ROUTER_MASTER_KEY: 'secret-123' }), false);
  assert.equal(isAuthorizedRequest('Bearer secret-123', { ROUTER_MASTER_KEY: 'secret-123' }), true);
});

test('extractSubpath and shouldFailoverStatus behave correctly', () => {
  assert.equal(extractSubpath('https://site.netlify.app/v1/chat/completions', 'POST'), '/chat/completions');
  assert.equal(extractSubpath('https://site.netlify.app/v1/models', 'GET'), '/models');
  assert.equal(extractSubpath('https://site.netlify.app/.netlify/functions/chat', 'GET'), '/models');

  assert.equal(shouldFailoverStatus(400), false);
  assert.equal(shouldFailoverStatus(401), true);
  assert.equal(shouldFailoverStatus(402), true);
  assert.equal(shouldFailoverStatus(403), true);
  assert.equal(shouldFailoverStatus(429), true);
  assert.equal(shouldFailoverStatus(500), true);
  assert.equal(shouldFailoverStatus(503), true);
});

test('handleRouterRequest handles OPTIONS, 401 auth, empty pool, and failover with modelOverride', async () => {
  // 1. OPTIONS preflight
  const optRes = await handleRouterRequest(
    new Request('http://localhost/v1/chat/completions', { method: 'OPTIONS' }),
  );
  assert.equal(optRes.status, 204);
  assert.equal(optRes.headers.get('Access-Control-Expose-Headers'), CORS_HEADERS['Access-Control-Expose-Headers']);

  // 2. Unauthorized
  const unauthRes = await handleRouterRequest(
    new Request('http://localhost/v1/models', { method: 'GET' }),
    { env: { ROUTER_MASTER_KEY: 'my-master' } },
  );
  assert.equal(unauthRes.status, 401);

  // 3. Empty pool returns readable 400 JSON
  const emptyRes = await handleRouterRequest(
    new Request('http://localhost/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: 'hi' }] }),
    }),
    { env: {}, fetchImpl: async () => new Response('Not Found', { status: 404 }) },
  );
  assert.equal(emptyRes.status, 400);
  const emptyJson = await emptyRes.json();
  assert.equal(emptyJson.error.code, 'no_active_keys');

  // 4. Failover across 3 slots: 429 -> 401 -> 200 with modelOverride
  const headerKeys = encodeCustomKeysBase64([
    { name: 'Slot-A', baseUrl: 'https://a.example/v1/', apiKey: 'sk-a', modelOverride: '' },
    { name: 'Slot-B', baseUrl: 'https://b.example/v1', apiKey: 'sk-b', modelOverride: '' },
    { name: 'Slot-C 🚀', baseUrl: 'https://c.example/v1/', apiKey: 'sk-c', modelOverride: 'override-model-99' },
  ]);

  const seenCalls = [];
  const fakeFetch = async (url, opts) => {
    seenCalls.push({ url, body: opts.body ? JSON.parse(opts.body) : null });
    if (url.startsWith('https://a.example')) {
      return new Response(JSON.stringify({ error: { message: 'rate limited' } }), { status: 429 });
    }
    if (url.startsWith('https://b.example')) {
      return new Response('<html>502 Bad Gateway</html>', { status: 502 });
    }
    return new Response(
      JSON.stringify({ id: 'ok', choices: [{ message: { content: 'berhasil' } }] }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  };

  // Deterministic rng returning 0.99 keeps order [Slot-A, Slot-B, Slot-C] in Fisher-Yates
  const okRes = await handleRouterRequest(
    new Request('http://localhost/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Custom-Keys': headerKeys,
      },
      body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: 'tes' }] }),
    }),
    { env: {}, fetchImpl: fakeFetch, rng: () => 0.99 },
  );

  assert.equal(okRes.status, 200);
  assert.equal(okRes.headers.get('X-Router-Attempts'), '3');
  assert.equal(okRes.headers.get('X-Router-Key-Slot'), 'Slot-C _');
  assert.equal(seenCalls[2].url, 'https://c.example/v1/chat/completions');
  assert.equal(seenCalls[2].body.model, 'override-model-99');

  // 5. Upstream 400 stops immediately without wasting attempts on other slots
  let badCalls = 0;
  const badFetch = async () => {
    badCalls += 1;
    return new Response(JSON.stringify({ error: { message: 'bad param' } }), { status: 400 });
  };
  const badRes = await handleRouterRequest(
    new Request('http://localhost/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Custom-Keys': headerKeys },
      body: JSON.stringify({ model: 'gpt-4o-mini', messages: [] }),
    }),
    { env: {}, fetchImpl: badFetch, rng: () => 0.99 },
  );
  assert.equal(badRes.status, 400);
  assert.equal(badCalls, 1);
  assert.equal(badRes.headers.get('X-Router-Attempts'), '1');
});

test('frontend utils validate input, parse split SSE chunks, escape HTML, and export JSON', () => {
  const invalid = validateCustomKeyInput({ name: 'x', baseUrl: 'invalid', apiKey: '' });
  assert.equal(invalid.valid, false);
  assert.ok(invalid.errors.baseUrl);
  assert.ok(invalid.errors.apiKey);

  const valid = validateCustomKeyInput({
    name: '  My Slot ',
    baseUrl: 'https://platform.yeta.ai/v1///',
    apiKey: ' sk-123 ',
    modelOverride: ' gpt-4o ',
  });
  assert.equal(valid.valid, true);
  assert.equal(valid.normalized.baseUrl, 'https://platform.yeta.ai/v1');
  assert.equal(valid.normalized.name, 'My Slot');

  // Split SSE across chunks mid-line
  const chunk1 = 'data: {"choices":[{"delta":{"content":"Halo "}}]}\n\ndata: {"choices":[{"delta":{"con';
  const chunk2 = 'tent":"Dunia!"}}]}\n\ndata: [DONE]\n';
  const p1 = parseSseChunkBuffer(chunk1);
  assert.equal(p1.events.length, 1);
  assert.equal(p1.events[0].content, 'Halo ');
  const p2 = parseSseChunkBuffer(p1.remainder + chunk2);
  assert.equal(p2.events.length, 2);
  assert.equal(p2.events[0].content, 'Dunia!');
  assert.equal(p2.events[1].done, true);

  assert.equal(escapeHtml('<script>alert("x")</script>'), '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;');

  const exported = JSON.parse(
    buildExportJson([
      { name: 'A', baseUrl: 'https://platform.yeta.ai/v1/', apiKey: 'sk-a', modelOverride: '', enabled: true },
      { name: 'B', baseUrl: 'https://b.ai/v1', apiKey: 'sk-b', enabled: false },
    ]),
  );
  assert.equal(exported.length, 1);
  assert.equal(exported[0].baseUrl, 'https://platform.yeta.ai/v1');
});

test('AES-256-GCM vault encryption & decryption works across frontend utils and backend function', async () => {
  const secretConfig = {
    routerMasterKey: 'sk-master-rahasia-999',
    yetaKeys: [
      { name: 'YETA_KEY_1', apiKey: 'sk-yeta-super-secret-1', enabled: true },
    ],
    customKeys: [
      { name: 'OpenRouter', baseUrl: 'https://openrouter.ai/api/v1/', apiKey: 'sk-or-secret-2', modelOverride: 'openai/gpt-4o-mini', enabled: true },
    ],
  };
  const passphrase = 'passphrase-kuat-2026';
  const envelope = await encryptVaultData(secretConfig, passphrase);

  assert.equal(envelope.alg, 'AES-256-GCM');
  assert.equal(envelope.v, 1);
  const serialized = JSON.stringify(envelope);
  // Ensure zero plaintext leakage in ciphertext envelope
  assert.equal(serialized.includes('sk-yeta-super-secret-1'), false);
  assert.equal(serialized.includes('sk-master-rahasia-999'), false);
  assert.equal(serialized.includes('sk-or-secret-2'), false);

  const preview = formatCipherPreview(envelope);
  assert.equal(preview.startsWith('enc:gcm:v1:'), true);

  // Frontend decryption succeeds with right passphrase and fails with wrong passphrase
  const decryptedClient = await decryptVaultData(envelope, passphrase);
  assert.deepEqual(decryptedClient, secretConfig);
  await assert.rejects(() => decryptVaultData(envelope, 'wrong-passphrase'));

  // Backend Netlify function decrypts the identical Web Crypto AES-256-GCM envelope
  const decryptedBackend = await decryptEncryptedEnvConfig(serialized, passphrase);
  assert.deepEqual(decryptedBackend, secretConfig);
  assert.equal(await decryptEncryptedEnvConfig(serialized, 'wrong-passphrase'), null);

  // End-to-end handleRouterRequest using ENCRYPTED_ROUTER_CONFIG + VAULT_PASSPHRASE
  const envWithEncryptedVault = {
    ENCRYPTED_ROUTER_CONFIG: serialized,
    VAULT_PASSPHRASE: passphrase,
  };
  const resolved = await resolveEffectiveEnv(envWithEncryptedVault);
  assert.equal(resolved.ROUTER_MASTER_KEY, 'sk-master-rahasia-999');
  assert.equal(resolved.YETA_KEY_VAULT_1, 'sk-yeta-super-secret-1');

  // Request without Bearer token is rejected 401
  const unauth = await handleRouterRequest(
    new Request('http://localhost/v1/models', { method: 'GET' }),
    { env: envWithEncryptedVault },
  );
  assert.equal(unauth.status, 401);

  // Request with valid Bearer token routes through decrypted Yeta/Custom keys
  const authOk = await handleRouterRequest(
    new Request('http://localhost/v1/models', {
      method: 'GET',
      headers: { Authorization: 'Bearer sk-master-rahasia-999' },
    }),
    {
      env: envWithEncryptedVault,
      fetchImpl: async () =>
        new Response(JSON.stringify({ data: [{ id: 'yeta-model-1' }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    },
  );
  assert.equal(authOk.status, 200);
  const modelsJson = await authOk.json();
  assert.equal(modelsJson.data[0].id, 'yeta-model-1');
});

test('validateYetaKeyInput, parseCustomKeysJsonInput, and buildPlainEnvExport work accurately', () => {
  const badYeta = validateYetaKeyInput({ name: 'YETA_KEY_1', apiKey: '   ' });
  assert.equal(badYeta.valid, false);

  const okYeta = validateYetaKeyInput({ name: 'YETA_KEY_2', apiKey: ' sk-yeta-abc ' });
  assert.equal(okYeta.valid, true);
  assert.equal(okYeta.normalized.baseUrl, 'https://platform.yeta.ai/v1');

  const badJson = parseCustomKeysJsonInput('{"not":"array"}');
  assert.equal(badJson.valid, false);

  const okJson = parseCustomKeysJsonInput(
    JSON.stringify([{ name: 'Grok', baseUrl: 'https://api.x.ai/v1/', apiKey: 'sk-xai-1' }]),
  );
  assert.equal(okJson.valid, true);
  assert.equal(okJson.items[0].baseUrl, 'https://api.x.ai/v1');

  const envExport = buildPlainEnvExport({
    masterKey: 'sk-master-1',
    yetaKeys: [{ name: 'YETA_KEY_1', apiKey: 'sk-y1', enabled: true }],
    customKeys: [{ name: 'Grok', baseUrl: 'https://api.x.ai/v1/', apiKey: 'sk-xai-1', modelOverride: '', enabled: true }],
  });
  assert.equal(envExport.includes('ROUTER_MASTER_KEY="sk-master-1"'), true);
  assert.equal(envExport.includes('YETA_KEY_1="sk-y1"'), true);
  assert.equal(envExport.includes('CUSTOM_KEYS_JSON=[{"name":"Grok","baseUrl":"https://api.x.ai/v1"'), true);
});

test('dashboard metrics compute total, remaining, usage, and exhausted APIs accurately', () => {
  assert.equal(isQuotaExhaustedError(402, 'Payment required'), true);
  assert.equal(isQuotaExhaustedError(429, 'Insufficient quota exceeded'), true);
  assert.equal(isQuotaExhaustedError(429, 'Too many requests, retry in 2s'), false);

  const sampleKeys = [
    { id: '1', name: 'YETA_KEY_1', enabled: true, tokenLimit: 10000, tokensUsed: 2500, exhausted: false },
    { id: '2', name: 'YETA_KEY_2', enabled: true, tokenLimit: 5000, tokensUsed: 5000, exhausted: false },
    { id: '3', name: 'OpenRouter', enabled: false, tokenLimit: 0, tokensUsed: 1200, exhausted: true, exhaustedReason: 'HTTP 402 Balance habis' },
  ];

  const metrics = computeDashboardMetrics(sampleKeys);
  assert.equal(metrics.totalApis, 3);
  assert.equal(metrics.activeApis, 2);
  assert.equal(metrics.disabledApis, 1);
  assert.equal(metrics.totalQuotaTokens, 15000);
  assert.equal(metrics.totalUsedTokens, 8700);
  assert.equal(metrics.remainingTokens, 7500);
  assert.equal(metrics.unlimitedApiCount, 1);
  assert.equal(metrics.exhaustedCount, 2);
  assert.deepEqual(metrics.exhaustedApis.map((x) => x.name), ['YETA_KEY_2', 'OpenRouter']);

  const updatedOk = applyUsageToVaultKey(
    { name: 'Slot-1', tokenLimit: 1000, tokensUsed: 800, requestsCount: 1 },
    { totalTokens: 250, status: 200 },
  );
  assert.equal(updatedOk.tokensUsed, 1050);
  assert.equal(updatedOk.requestsCount, 2);
  assert.equal(updatedOk.exhausted, true);

  const updated402 = applyUsageToVaultKey(
    { name: 'Slot-2', tokenLimit: 0, tokensUsed: 100, requestsCount: 0 },
    { totalTokens: 0, status: 402, errorMessage: 'Insufficient credits' },
  );
  assert.equal(updated402.exhausted, true);
  assert.equal(updated402.exhaustedReason.includes('402'), true);
});

test('connected app validation, merge, and /v1/status telemetry work end to end', async () => {
  const invalidApp = validateConnectedAppInput({ name: '', originUrl: 'ftp://bad.test' });
  assert.equal(invalidApp.valid, false);
  assert.ok(invalidApp.errors.name);
  assert.ok(invalidApp.errors.originUrl);

  const validApp = validateConnectedAppInput({
    name: 'My Web Portal',
    originUrl: 'https://portal.example.com/',
    clientType: 'Web App',
    model: 'gpt-4o-mini',
  });
  assert.equal(validApp.valid, true);
  assert.equal(validApp.normalized.originUrl, 'https://portal.example.com');

  const merged = mergeConnectedApps(
    [{ id: 'a1', name: 'My Web Portal', originUrl: 'https://portal.example.com', requestsCount: 1, tokensUsed: 50 }],
    [{ id: 's1', name: 'My Web Portal', originUrl: 'https://portal.example.com', requestsCount: 4, tokensUsed: 300, lastModel: 'gpt-4o' }],
  );
  assert.equal(merged.length, 1);
  assert.equal(merged[0].requestsCount, 4);
  assert.equal(merged[0].tokensUsed, 300);
  assert.equal(merged[0].lastModel, 'gpt-4o');

  resetRuntimeTelemetry();
  const env = { YETA_KEY_1: 'sk-yeta-secret-9999', ROUTER_MASTER_KEY: 'master-123' };

  // Unauthorized /v1/status rejected with 401
  const unauthStatus = await handleRouterRequest(
    new Request('http://localhost/v1/status', { method: 'GET' }),
    { env },
  );
  assert.equal(unauthStatus.status, 401);

  // Chat completion updates server runtime telemetry (tokens & connected client origin)
  const chatRes = await handleRouterRequest(
    new Request('http://localhost/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer master-123',
        Origin: 'https://client-web.example.com',
        'X-App-Name': 'Client Web App',
      },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'hi' }] }),
    }),
    {
      env,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            id: 'chat-1',
            model: 'deepseek-chat',
            choices: [{ message: { content: 'ok' } }],
            usage: { prompt_tokens: 10, completion_tokens: 15, total_tokens: 25 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    },
  );
  assert.equal(chatRes.status, 200);

  const statusRes = await handleRouterRequest(
    new Request('http://localhost/v1/status', {
      method: 'GET',
      headers: { Authorization: 'Bearer master-123' },
    }),
    { env },
  );
  assert.equal(statusRes.status, 200);
  const statusJson = await statusRes.json();
  assert.equal(statusJson.totalSlots, 1);
  assert.equal(statusJson.lastModelUsed, 'deepseek-chat');
  assert.equal(statusJson.totalTokens, 25);
  assert.equal(statusJson.slots[0].maskedKey.includes('9999'), true);
  assert.equal(statusJson.slots[0].maskedKey.includes('secret'), false);
  assert.equal(statusJson.connectedClients[0].name, 'Client Web App');
  assert.equal(statusJson.connectedClients[0].tokensUsed, 25);
});

test('validateSignUpInput and validateLoginInput enforce strict rules without demo fallbacks', () => {
  const invalidSignUp = validateSignUpInput({
    displayName: 'A',
    email: 'not-an-email',
    password: '123',
    confirmPassword: '456',
  });
  assert.equal(invalidSignUp.valid, false);
  assert.ok(invalidSignUp.errors.displayName);
  assert.ok(invalidSignUp.errors.email);
  assert.ok(invalidSignUp.errors.password);
  assert.ok(invalidSignUp.errors.confirmPassword);

  const validSignUp = validateSignUpInput({
    displayName: '  Budi Santoso ',
    email: ' Budi@Example.COM ',
    password: 'PasswordKuat123',
    confirmPassword: 'PasswordKuat123',
  });
  assert.equal(validSignUp.valid, true);
  assert.equal(validSignUp.normalized.displayName, 'Budi Santoso');
  assert.equal(validSignUp.normalized.email, 'budi@example.com');
  assert.equal(validSignUp.normalized.password, 'PasswordKuat123');

  const invalidLogin = validateLoginInput({ email: '', password: '' });
  assert.equal(invalidLogin.valid, false);
  assert.ok(invalidLogin.errors.email);
  assert.ok(invalidLogin.errors.password);

  const validLogin = validateLoginInput({ email: ' User@Mighty.AI ', password: 'secret' });
  assert.equal(validLogin.valid, true);
  assert.equal(validLogin.normalized.email, 'user@mighty.ai');
});

test('mapFirebaseAuthError, per-UID storage isolation, and Firestore helpers behave accurately', async () => {
  assert.match(mapFirebaseAuthError('auth/operation-not-allowed'), /Email\/Password/i);
  assert.match(mapFirebaseAuthError('auth/email-already-in-use'), /sudah terdaftar/i);
  assert.match(mapFirebaseAuthError('auth/invalid-credential'), /salah/i);
  assert.equal(mapFirebaseAuthError('auth/unknown-code', 'Pesan fallback'), 'Pesan fallback');

  // Per-UID vault key isolation prevents cross-account leakage
  assert.equal(getUserVaultStorageKey('user_123'), 'mighty_ai_router_vault_v1_user_123');
  assert.equal(getUserVaultStorageKey('user_abc'), 'mighty_ai_router_vault_v1_user_abc');
  assert.notEqual(getUserVaultStorageKey('user_123'), getUserVaultStorageKey('user_abc'));
  assert.equal(getUserVaultStorageKey('../weird/uid!'), 'mighty_ai_router_vault_v1_weirduid');
  assert.equal(getUserVaultModeStorageKey('user_123'), 'mighty_ai_router_mode_v1_user_123');

  // getAccountDerivedPassphrase is deterministic per account UID and empty for empty UID
  assert.equal(getAccountDerivedPassphrase('user_123'), 'mighty-vault-account-key-v1:user_123');
  assert.equal(getAccountDerivedPassphrase('user_456'), 'mighty-vault-account-key-v1:user_456');
  assert.notEqual(getAccountDerivedPassphrase('user_123'), getAccountDerivedPassphrase('user_456'));
  assert.equal(getAccountDerivedPassphrase(''), '');

  // Envelope encrypted with account passphrase can be decrypted deterministically across devices
  const accountPass = getAccountDerivedPassphrase('user_123');
  const accountVaultEnvelope = await encryptVaultData({ testKey: 'sk-secret-account-99' }, accountPass);
  const decryptedAccountVault = await decryptVaultData(accountVaultEnvelope, accountPass);
  assert.equal(decryptedAccountVault.testKey, 'sk-secret-account-99');

  const profile = buildFirestoreUserProfilePayload({
    uid: 'uid-999',
    displayName: '   ',
    email: 'Admin@Mighty.Test',
  });
  assert.deepEqual(profile, {
    uid: 'uid-999',
    displayName: 'admin',
    email: 'admin@mighty.test',
    role: 'user',
  });

  const info = createFirestoreErrorInfo(
    new Error('Missing or insufficient permissions.'),
    OperationType.GET,
    'users/uid-999/vault/primary',
    {
      uid: 'uid-999',
      email: 'admin@mighty.test',
      emailVerified: true,
      isAnonymous: false,
      tenantId: null,
      providerData: [{ providerId: 'password', email: 'admin@mighty.test' }],
    },
  );
  assert.equal(info.operationType, 'get');
  assert.equal(info.path, 'users/uid-999/vault/primary');
  assert.equal(info.authInfo.userId, 'uid-999');
  assert.equal(info.authInfo.emailVerified, true);
  assert.equal(info.authInfo.providerInfo[0].providerId, 'password');
});

test('ServerGatewayStore persists encrypted pools and routes external apps without X-Custom-Keys header', async () => {
  const tempCache = path.join(os.tmpdir(), `mighty-gateway-test-${Date.now()}.enc`);
  const secret = 'test-gateway-secret-123';

  try {
    const store = new ServerGatewayStore({ cacheFilePath: tempCache, secret });
    store.upsertUserPool('uid_open', {
      routerMasterKey: '',
      yetaKeys: [{ name: 'YETA_OPEN_1', apiKey: 'sk-yeta-open-secret', enabled: true }],
      customKeys: [
        {
          name: 'DeepSeek-Custom',
          baseUrl: 'https://custom-provider.example/v1/',
          apiKey: 'sk-custom-open-secret',
          modelOverride: '',
          enabled: true,
        },
      ],
    });

    // Verify encrypted disk file never contains plaintext keys
    const rawDisk = fs.readFileSync(tempCache, 'utf8');
    assert.equal(rawDisk.includes('sk-yeta-open-secret'), false);
    assert.equal(rawDisk.includes('sk-custom-open-secret'), false);

    // Reload store from disk to verify persistence across server restarts
    const reloadedStore = new ServerGatewayStore({ cacheFilePath: tempCache, secret });
    const envOpen = reloadedStore.resolveEnvForRequest({}, '');
    const poolOpen = buildKeyPool({ env: envOpen });
    assert.equal(poolOpen.length, 2);

    // Simulate external app request calling /v1/chat/completions WITHOUT X-Custom-Keys header
    let calledUrl = '';
    const externalRes = await handleRouterRequest(
      new Request('http://localhost/v1/chat/completions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: 'deepseek-v4.1-flash-uncensored',
          messages: [{ role: 'user', content: 'Buat 1 soal' }],
        }),
      }),
      {
        env: envOpen,
        fetchImpl: async (url) => {
          calledUrl = url;
          return new Response(
            JSON.stringify({ id: 'gen-1', choices: [{ message: { content: 'Soal 1' } }] }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        },
      },
    );
    assert.equal(externalRes.status, 200);
    assert.equal(calledUrl.endsWith('/chat/completions'), true);

    // Multi-tenant isolation via Master Key
    reloadedStore.upsertUserPool('uid_protected', {
      routerMasterKey: 'sk-master-protected-777',
      yetaKeys: [],
      customKeys: [
        {
          name: 'Protected-Slot',
          baseUrl: 'https://protected.example/v1',
          apiKey: 'sk-protected-secret',
          enabled: true,
        },
      ],
    });

    const envProtected = reloadedStore.resolveEnvForRequest({}, 'Bearer sk-master-protected-777');
    const protectedPool = buildKeyPool({ env: envProtected });
    assert.equal(protectedPool.length, 1);
    assert.equal(protectedPool[0].name, 'Protected-Slot');

    // Wrong master key should fall back to open pool or reject if no open pool
    const encryptedRoundtrip = decryptGatewayStoreMap(
      encryptGatewayStoreMap(reloadedStore.poolsByUid, secret),
      secret,
    );
    assert.equal(encryptedRoundtrip.size, 2);
  } finally {
    if (fs.existsSync(tempCache)) {
      fs.unlinkSync(tempCache);
    }
  }
});

test('Netlify Function handles /api/gateway/sync and cold-start Cloud Gateway Pool lookup', async () => {
  resetRuntimeTelemetry();
  resetRuntimeGatewayPools();

  // 1. Unauthenticated sync must return 401
  const unauthSync = await handleRouterRequest(
    new Request('https://my-site.netlify.app/api/gateway/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yetaKeys: [{ apiKey: 'sk-test' }] }),
    }),
    { env: {} },
  );
  assert.equal(unauthSync.status, 401);

  // 2. Authenticated sync via /.netlify/functions/chat/gateway/sync succeeds and warms runtime pool
  const mockNetlifyFetch = async (url, opts) => {
    if (String(url).includes('identitytoolkit.googleapis.com')) {
      return new Response(
        JSON.stringify({ users: [{ localId: 'uid_netlify_1', email: 'net@example.com' }] }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }
    if (String(url).startsWith('https://platform.yeta.ai/v1/chat/completions')) {
      return new Response(
        JSON.stringify({ id: 'net-warm', choices: [{ message: { content: 'Warm OK' } }] }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }
    return new Response('not found', { status: 404 });
  };

  const syncRes = await handleRouterRequest(
    new Request('https://my-site.netlify.app/.netlify/functions/chat/gateway/sync', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer fake-firebase-id-token',
      },
      body: JSON.stringify({
        routerMasterKey: '',
        yetaKeys: [{ name: 'YETA_KEY_1', apiKey: 'sk-netlify-yeta-1', enabled: true }],
        customKeys: [],
      }),
    }),
    {
      env: { FIREBASE_PROJECT_ID: 'mighty-ai-router', FIREBASE_WEB_API_KEY: 'test-web-key' },
      fetchImpl: mockNetlifyFetch,
    },
  );
  assert.equal(syncRes.status, 200);
  const syncJson = await syncRes.json();
  assert.equal(syncJson.ok, true);
  assert.equal(syncJson.runtime, 'netlify');
  assert.equal(syncJson.activeSlotsCount, 1);

  // Warm runtime pool serves /v1/chat/completions immediately
  const warmChatRes = await handleRouterRequest(
    new Request('https://my-site.netlify.app/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: 'hi' }] }),
    }),
    { env: {}, fetchImpl: mockNetlifyFetch },
  );
  assert.equal(warmChatRes.status, 200);

  // 3. Cold start Netlify recovery via Firestore /gatewayPools/{poolId} with Router Master Key
  resetRuntimeGatewayPools();
  const masterKey = 'sk-router-netlify-master-999';
  const clientPoolId = await deriveGatewayPoolId(masterKey);
  const serverPoolId = deriveGatewayPoolIdServer(masterKey);
  assert.equal(clientPoolId, serverPoolId);
  assert.match(clientPoolId, /^[a-f0-9]{64}$/);

  const cloudEnvelope = await encryptVaultData(
    {
      routerMasterKey: masterKey,
      yetaKeys: [{ name: 'YETA_KEY_CLOUD', apiKey: 'sk-yeta-cloud-coldstart', enabled: true }],
      customKeys: [],
    },
    masterKey,
  );

  let upstreamAuthSeen = '';
  const coldStartFetch = async (url, opts) => {
    const urlStr = String(url);
    if (urlStr.includes(`/documents/gatewayPools/${serverPoolId}`)) {
      return new Response(
        JSON.stringify({
          fields: {
            ownerId: { stringValue: 'uid_netlify_1' },
            v: { integerValue: String(cloudEnvelope.v) },
            alg: { stringValue: cloudEnvelope.alg },
            kdf: { stringValue: cloudEnvelope.kdf },
            iter: { integerValue: String(cloudEnvelope.iter) },
            salt: { stringValue: cloudEnvelope.salt },
            iv: { stringValue: cloudEnvelope.iv },
            ct: { stringValue: cloudEnvelope.ct },
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }
    if (urlStr === 'https://platform.yeta.ai/v1/chat/completions') {
      upstreamAuthSeen = opts?.headers?.Authorization || '';
      return new Response(
        JSON.stringify({ id: 'cloud-ok', choices: [{ message: { content: 'Cold-start OK' } }] }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }
    return new Response('unexpected url: ' + urlStr, { status: 404 });
  };

  const coldStartRes = await handleRouterRequest(
    new Request('https://my-site.netlify.app/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${masterKey}`,
      },
      body: JSON.stringify({
        model: 'deepseek-v4.1-flash-uncensored',
        messages: [{ role: 'user', content: 'Generate soal' }],
      }),
    }),
    {
      env: { FIREBASE_PROJECT_ID: 'mighty-ai-router', FIREBASE_WEB_API_KEY: 'test-web-key' },
      fetchImpl: coldStartFetch,
    },
  );
  assert.equal(coldStartRes.status, 200);
  assert.equal(upstreamAuthSeen, 'Bearer sk-yeta-cloud-coldstart');

  // 4. Cold-start request to /v1 without auth OR with wrong key returns 401 invalid_api_key when gatewayConfig/public enforces Master Key
  resetRuntimeGatewayPools();
  const coldAuthFetch = async (url) => {
    const urlStr = String(url);
    if (urlStr.includes('/documents/gatewayConfig/public')) {
      return new Response(
        JSON.stringify({ fields: { masterKeyRequired: { booleanValue: true } } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }
    if (urlStr.includes('/documents/gatewayPools/')) {
      return new Response('Not Found', { status: 404 });
    }
    return new Response('unexpected: ' + urlStr, { status: 500 });
  };

  const noAuthV1Res = await handleRouterRequest(
    new Request('https://my-site.netlify.app/v1', { method: 'GET' }),
    {
      env: { FIREBASE_PROJECT_ID: 'mighty-ai-router', FIREBASE_WEB_API_KEY: 'test-web-key' },
      fetchImpl: coldAuthFetch,
    },
  );
  assert.equal(noAuthV1Res.status, 401);
  const noAuthJson = await noAuthV1Res.json();
  assert.equal(noAuthJson.error.code, 'invalid_api_key');
  assert.equal(noAuthJson.error.type, 'authentication_error');

  const wrongKeyRes = await handleRouterRequest(
    new Request('https://my-site.netlify.app/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer sk-wrong-master-key',
      },
      body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: 'hi' }] }),
    }),
    {
      env: { FIREBASE_PROJECT_ID: 'mighty-ai-router', FIREBASE_WEB_API_KEY: 'test-web-key' },
      fetchImpl: coldAuthFetch,
    },
  );
  assert.equal(wrongKeyRes.status, 401);
  const wrongKeyJson = await wrongKeyRes.json();
  assert.equal(wrongKeyJson.error.code, 'invalid_api_key');

  resetRuntimeGatewayPools();
});




