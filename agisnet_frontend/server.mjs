import express from 'express';
import { createProxyMiddleware } from 'http-proxy-middleware';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { backendOrigin } from './backend-origin.mjs';

const app = express();
const root = path.dirname(fileURLToPath(import.meta.url));
const backend = backendOrigin(process.env);
const port = Number(process.env.PORT || 3000);

function proxyError(response, status, code) {
  const requestId = randomUUID().replaceAll('-', '');
  response.status(status).set({
    'cache-control': 'no-store',
    'x-agisnet-api-version': '1',
    'x-agisnet-contract-version': '1.0',
    'x-request-id': requestId,
  }).json({ error: { code, request_id: requestId } });
}

app.get('/health', (_request, response) => response.json({ status: 'ok' }));

if (backend) {
  app.use('/api', createProxyMiddleware({
    target: backend,
    followRedirects: false,
    changeOrigin: true,
    pathRewrite: { '^/api': '' },
    on: {
      error: (_error, _request, response) => {
        if ('writeHead' in response && !response.headersSent) {
          proxyError(response, 502, 'backend_unavailable');
        }
      },
    },
  }));
} else {
  app.use('/api', (_request, response) => proxyError(response, 503, 'backend_not_configured'));
}

app.use(express.static(path.join(root, 'dist'), { index: 'index.html' }));
app.get('*', (_request, response) => response.sendFile(path.join(root, 'dist', 'index.html')));

app.listen(port, '0.0.0.0', () => {
  console.log(`AgisNet frontend listening on ${port}`);
});
