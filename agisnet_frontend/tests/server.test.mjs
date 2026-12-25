import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { backendOrigin } from '../backend-origin.mjs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

test('staging refuses ambiguous or unverified origins before listening', () => {
  const origin = 'https://api.example.test';
  const env = { AGISNET_ENV: 'staging', AGISNET_BACKEND_URL: origin, AGISNET_STAGING_BACKEND_ORIGIN: origin };
  assert.equal(backendOrigin(env), origin);
  for (const backend of ['', 'https://other.example.test', 'http://api.example.test', 'https://api.example.test/path']) {
    assert.throws(() => backendOrigin({ ...env, AGISNET_BACKEND_URL: backend }), /verified HTTPS/);
  }
  assert.throws(() => backendOrigin({ ...env, AGISNET_ENV: undefined }), /verified HTTPS/);
  assert.throws(() => backendOrigin({ ...env, AGISNET_STAGING_BACKEND_ORIGIN: undefined }), /verified HTTPS/);
});

async function unusedPort() {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Could not allocate a local test port');
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  return address.port;
}

test('production server serves the app and forwards authenticated API calls to the backend', async () => {
  let observedPath = '';
  let observedAuthorization = '';
  const backend = createServer((request, response) => {
    observedPath = request.url ?? '';
    observedAuthorization = request.headers.authorization ?? '';
    response.writeHead(200, {
      'content-type': 'application/json',
      'x-agisnet-api-version': '1',
      'x-agisnet-contract-version': '1.0',
    });
    response.end(JSON.stringify({ api_version: '1', contract_version: '1.0' }));
  });
  backend.listen(0, '127.0.0.1');
  await once(backend, 'listening');
  const backendAddress = backend.address();
  if (!backendAddress || typeof backendAddress === 'string') throw new Error('Could not start mock backend');

  const port = await unusedPort();
  const frontend = spawn(process.execPath, ['server.mjs'], {
    cwd: root,
    env: { ...process.env, PORT: String(port), AGISNET_BACKEND_URL: `http://127.0.0.1:${backendAddress.port}` },
    stdio: 'ignore',
  });

  try {
    let ready = false;
    for (let attempt = 0; attempt < 40 && !ready; attempt += 1) {
      try {
        const response = await fetch(`http://127.0.0.1:${port}/health`);
        ready = response.ok;
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    }
    assert.equal(ready, true, 'frontend server should become ready');

    const page = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(page.status, 200);
    assert.match(await page.text(), /AgisNet/);

    const api = await fetch(`http://127.0.0.1:${port}/api/v1/status`, {
      headers: { Authorization: 'Bearer test-token' },
    });
    assert.equal(api.status, 200);
    assert.equal(api.headers.get('x-agisnet-api-version'), '1');
    assert.equal(observedPath, '/v1/status');
    assert.equal(observedAuthorization, 'Bearer test-token');
  } finally {
    frontend.kill();
    await new Promise((resolve) => backend.close(resolve));
  }
});

test('unconfigured backend returns a versioned, explicit API error', async () => {
  const port = await unusedPort();
  const frontend = spawn(process.execPath, ['server.mjs'], {
    cwd: root,
    env: { ...process.env, PORT: String(port), AGISNET_BACKEND_URL: '' },
    stdio: 'ignore',
  });

  try {
    let ready = false;
    for (let attempt = 0; attempt < 40 && !ready; attempt += 1) {
      try {
        ready = (await fetch(`http://127.0.0.1:${port}/health`)).ok;
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    }
    assert.equal(ready, true, 'frontend server should become ready');

    const response = await fetch(`http://127.0.0.1:${port}/api/v1/status`);
    assert.equal(response.status, 503);
    assert.equal(response.headers.get('x-agisnet-api-version'), '1');
    assert.equal((await response.json()).error.code, 'backend_not_configured');
  } finally {
    frontend.kill();
  }
});

test('unreachable backend returns a neutral, versioned gateway error', async () => {
  const deadPort = await unusedPort();
  const port = await unusedPort();
  const frontend = spawn(process.execPath, ['server.mjs'], {
    cwd: root,
    env: { ...process.env, PORT: String(port), AGISNET_BACKEND_URL: `http://127.0.0.1:${deadPort}` },
    stdio: 'ignore',
  });

  try {
    let ready = false;
    for (let attempt = 0; attempt < 40 && !ready; attempt += 1) {
      try {
        ready = (await fetch(`http://127.0.0.1:${port}/health`)).ok;
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    }
    assert.equal(ready, true, 'frontend server should become ready');

    const response = await fetch(`http://127.0.0.1:${port}/api/v1/status`);
    assert.equal(response.status, 502);
    assert.equal(response.headers.get('x-agisnet-api-version'), '1');
    assert.equal((await response.json()).error.code, 'backend_unavailable');
  } finally {
    frontend.kill();
  }
});
