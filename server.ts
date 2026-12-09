import dotenv from 'dotenv';
import express, { type Request as ExpressRequest, type Response as ExpressResponse } from 'express';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import chatFunction from './netlify/functions/chat.mjs';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.resolve(__dirname, 'public');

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

      const webResponse = await chatFunction(webRequest);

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
  res.sendFile(path.resolve(__dirname, 'firebase-applet-config.json'));
});

app.use(express.static(publicDir));

app.get('*', (_req: ExpressRequest, res: ExpressResponse) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Mighty AI Router running on http://localhost:${PORT}`);
});
