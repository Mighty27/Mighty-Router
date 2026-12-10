import dotenv from 'dotenv';
import express, { type Request as ExpressRequest, type Response as ExpressResponse } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { handleRouterRequest } from './netlify/functions/chat.mjs';
import { ServerGatewayStore } from './server-gateway-store.mjs';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.resolve(__dirname, 'public');
const firebaseConfigPath = path.resolve(__dirname, 'firebase-applet-config.json');

function loadFirebaseConfigSafely() {
  try {
    return JSON.parse(fs.readFileSync(firebaseConfigPath, 'utf8'));
  } catch {
    return {};
  }
}

const firebaseConfig = loadFirebaseConfigSafely();
const gatewayCacheSecret =
  process.env.GATEWAY_CACHE_SECRET ||
  `${firebaseConfig.projectId || 'mighty-ai-router'}:${firebaseConfig.apiKey || 'local-cache'}`;

const gatewayStore = new ServerGatewayStore({
  cacheFilePath: path.resolve(__dirname, '.gateway-runtime-cache.enc'),
  secret: gatewayCacheSecret,
});

async function verifyFirebaseIdToken(idToken: string): Promise<{ uid: string; email: string } | null> {
  const apiKey = typeof firebaseConfig.apiKey === 'string' ? firebaseConfig.apiKey.trim() : '';
  if (!apiKey || !idToken) return null;

  try {
    const res = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ idToken }),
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

const app = express();
const PORT = 3000;

async function readRawBody(req: ExpressRequest): Promise<Buffer | undefined> {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    return undefined;
  }
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

app.post('/api/gateway/sync', async (req: ExpressRequest, res: ExpressResponse) => {
  try {
    const authHeader = String(req.headers.authorization || '');
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    const idToken = match ? match[1].trim() : '';
    if (!idToken) {
      res.status(401).json({ ok: false, error: 'Missing Firebase ID token.' });
      return;
    }

    const verifiedUser = await verifyFirebaseIdToken(idToken);
    if (!verifiedUser) {
      res.status(401).json({ ok: false, error: 'Invalid or expired Firebase ID token.' });
      return;
    }

    const bodyBuffer = await readRawBody(req);
    const rawJson = bodyBuffer ? bodyBuffer.toString('utf8') : '{}';
    const parsed = JSON.parse(rawJson);

    const saved = gatewayStore.upsertUserPool(verifiedUser.uid, parsed);
    const activeSlotsCount = saved.yetaKeys.length + saved.customKeys.length;

    res.json({
      ok: true,
      uid: verifiedUser.uid,
      runtime: 'node-server',
      activeSlotsCount,
      masterKeyConfigured: Boolean(saved.routerMasterKey),
      durableSync: true,
    });
  } catch (err) {
    console.error('Gateway sync error:', err);
    res.status(400).json({
      ok: false,
      error: err instanceof Error ? err.message : 'Gagal menyinkronkan key ke server gateway.',
    });
  }
});

app.all(
  ['/v1', '/v1/*', '/.netlify/functions/chat', '/.netlify/functions/chat/*'],
  async (req: ExpressRequest, res: ExpressResponse) => {
    try {
      const protocol = req.protocol || 'http';
      const host = req.get('host') || `localhost:${PORT}`;
      const fullUrl = `${protocol}://${host}${req.originalUrl}`;

      const headers = new Headers();
      for (const [key, value] of Object.entries(req.headers)) {
        if (value === undefined) continue;
        if (Array.isArray(value)) {
          headers.set(key, value.join(', '));
        } else {
          headers.set(key, String(value));
        }
      }

      const bodyBuffer = await readRawBody(req);
      const webRequest = new Request(fullUrl, {
        method: req.method,
        headers,
        body: bodyBuffer && bodyBuffer.length > 0 ? new Uint8Array(bodyBuffer) : undefined,
      });

      const effectiveEnv = gatewayStore.resolveEnvForRequest(
        process.env,
        headers.get('authorization') || '',
      );
      const webResponse = await handleRouterRequest(webRequest, { env: effectiveEnv });

      res.status(webResponse.status);
      webResponse.headers.forEach((value: string, key: string) => {
        res.setHeader(key, value);
      });

      if (!webResponse.body) {
        res.end();
        return;
      }

      const nodeStream = Readable.fromWeb(
        webResponse.body as unknown as Parameters<typeof Readable.fromWeb>[0],
      );
      nodeStream.on('error', () => {
        if (!res.headersSent) {
          res.status(502).json({ error: { message: 'Stream interrupted' } });
        } else {
          res.end();
        }
      });
      nodeStream.pipe(res);
    } catch (err) {
      console.error('Local gateway adapter error:', err);
      if (!res.headersSent) {
        res.status(500).json({
          error: {
            message: err instanceof Error ? err.message : 'Internal Server Error',
            type: 'server_error',
          },
        });
      }
    }
  },
);

app.get('/firebase-applet-config.json', (_req: ExpressRequest, res: ExpressResponse) => {
  res.sendFile(firebaseConfigPath);
});

app.use(express.static(publicDir));

app.get('*', (_req: ExpressRequest, res: ExpressResponse) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Mighty AI Router running on http://localhost:${PORT}`);
});
