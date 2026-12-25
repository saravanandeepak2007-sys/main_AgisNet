import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as api from '../src/api.ts';

const savedFetch = globalThis.fetch;
const headers = {
  'content-type': 'application/json',
  'x-agisnet-api-version': '1',
  'x-agisnet-contract-version': '1.0',
};

function jsonResponse(value, status = 200) {
  return new Response(JSON.stringify(value), { status, headers });
}

function connection(overrides = {}) {
  return {
    id: 'connection-1', account_email: 'synthetic@example.test', status: 'connected', sync_status: 'metadata_only',
    full_content_consent: false, cloud_analysis_consent: false, external_url_analysis_consent: false, ...overrides,
  };
}

test('Gmail OAuth uses the authenticated endpoint and accepts only Google authorization URLs', async (t) => {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return jsonResponse({ authorization_url: 'https://accounts.google.com/o/oauth2/v2/auth?scope=gmail.readonly' });
  };
  t.after(() => { globalThis.fetch = savedFetch; });

  const url = await api.startGmailOAuth('synthetic-token');
  assert.equal(new URL(url).origin, 'https://accounts.google.com');
  assert.equal(calls[0].url, '/api/v1/email/oauth/start');
  assert.equal(calls[0].init.headers.Authorization, 'Bearer synthetic-token');
  assert.deepEqual(JSON.parse(calls[0].init.body), { consent: true });
});

test('Gmail OAuth rejects a backend authorization URL outside the Google consent host', async (t) => {
  globalThis.fetch = async () => jsonResponse({ authorization_url: 'https://attacker.example.test/oauth' });
  t.after(() => { globalThis.fetch = savedFetch; });
  await assert.rejects(api.startGmailOAuth('synthetic-token'), (error) => error.code === 'invalid_response');
});

test('Gmail rejects ambiguous authorization, accounts and sync responses', async (t) => {
  t.after(() => { globalThis.fetch = savedFetch; });
  const invalid = (error) => error.code === 'invalid_response';
  for (const suffix of ['', '?scope=gmail.readonly#other']) {
    globalThis.fetch = async () => jsonResponse({ authorization_url: 'https://accounts.google.com/o/oauth2/v2/auth' + suffix });
    await assert.rejects(api.startGmailOAuth('synthetic'), invalid);
  }
  for (const connections of [[connection(), connection()], [connection({ cloud_analysis_consent: true })],
    [connection({ status: 'unknown' })], [connection({ id: '..' })]]) {
    globalThis.fetch = async () => jsonResponse({ connections });
    await assert.rejects(api.getGmailConnections('synthetic'), invalid);
  }
  for (const processed of [-1, 0.5, '1', 2]) {
    globalThis.fetch = async () => jsonResponse({ processed, metadata_only: 1 });
    await assert.rejects(api.syncGmail('synthetic', 'connection-1'), invalid);
  }
  globalThis.fetch = async () => jsonResponse({ processed: 1, metadata_only: 1 });
  await api.syncGmail('synthetic', 'connection-1');
});

test('Gmail refuses duplicate messages and unsafe path segments before a request', async (t) => {
  t.after(() => { globalThis.fetch = savedFetch; });
  const invalid = (error) => error.code === 'invalid_response';
  const row = { id: 'message-1', analysis_status: 'not_analyzed', completeness: 'metadata_only' };
  let requests = 0;
  globalThis.fetch = async () => { requests++; return jsonResponse({ messages: [row, row], next_page_token: null }); };
  await assert.rejects(api.getGmailMessages('synthetic', 'connection-1'), invalid);
  await assert.rejects(api.analyzeGmailMessage('synthetic', 'connection-1', '..'), invalid);
  await assert.rejects(api.disconnectGmail('synthetic', '../other'), invalid);
  assert.equal(requests, 1);
});

test('metadata search and pagination use the authenticated connection endpoint', async (t) => {
  let observedUrl = '';
  globalThis.fetch = async (url) => {
    observedUrl = String(url);
    return jsonResponse({
      messages: [{ id: 'message-1', sender: 'Synthetic sender', subject: 'Synthetic subject',
        completeness: 'metadata_only', analysis_status: 'not_analyzed', analysis_result: null }],
      next_page_token: 'cursor-two',
    });
  };
  t.after(() => { globalThis.fetch = savedFetch; });

  const page = await api.getGmailMessages('synthetic-token', 'connection-1', 'synthetic', 'cursor-one');
  assert.deepEqual(page.messages.map((message) => message.id), ['message-1']);
  assert.equal(page.next_page_token, 'cursor-two');
  assert.match(observedUrl, /search=synthetic/);
  assert.match(observedUrl, /page_token=cursor-one/);
});

test('Gemini and external URL sharing consent use distinct routes and request bodies', async (t) => {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), body: JSON.parse(init.body) });
    return jsonResponse(connection({ full_content_consent: true, cloud_analysis_consent: true,
      external_url_analysis_consent: true }));
  };
  t.after(() => { globalThis.fetch = savedFetch; });

  await api.setGmailConsent('synthetic-token', 'connection-1', 'cloud-analysis', true);
  await api.setGmailConsent('synthetic-token', 'connection-1', 'external-url-analysis', true);
  assert.equal(calls[0].url, '/api/v1/email/connections/connection-1/cloud-analysis-consent');
  assert.equal(calls[1].url, '/api/v1/email/connections/connection-1/external-url-analysis-consent');
  assert.deepEqual(calls.map((call) => call.body), [{ enabled: true }, { enabled: true }]);
});

test('Gmail rejects wrong IDs, missing verdicts and verdicts on rejected messages', async (t) => {
  t.after(() => { globalThis.fetch = savedFetch; });
  const rejected = { id: 'message-1', completeness: 'metadata_only', analysis_status: 'unsupported' };
  for (const message of [{ ...rejected, id: 'another' }, { ...rejected, analysis_status: 'completed' },
    { ...rejected, analysis_result: { risk_level: 'low', risk_score: 0 } }]) {
    globalThis.fetch = async () => jsonResponse(message);
    await assert.rejects(api.analyzeGmailMessage('synthetic', 'connection-1', 'message-1'),
      (error) => error.code === 'invalid_response');
  }
  globalThis.fetch = async () => jsonResponse(rejected);
  assert.deepEqual(await api.analyzeGmailMessage('synthetic', 'connection-1', 'message-1'), rejected);
});

test('Gmail reauthorization and expired application sessions give separate instructions', async (t) => {
  t.after(() => { globalThis.fetch = savedFetch; });
  for (const [code, hint] of [['google_reauth_required', /Connect Gmail/], ['unauthorized', /Settings/]]) {
    globalThis.fetch = async () => jsonResponse({ error: { code } }, 401);
    await assert.rejects(api.getGmailConnections('synthetic'), (error) => {
      assert.match(api.errorMessage(error), hint);
      return true;
    });
  }
});

test('disconnect distinguishes a pending Google revocation from a completed disconnect', async (t) => {
  t.after(() => { globalThis.fetch = savedFetch; });
  for (const status of ['disconnected', 'revocation_pending']) {
    globalThis.fetch = async () => jsonResponse({ status });
    assert.equal(await api.disconnectGmail('synthetic', 'connection-1'), status);
  }
  globalThis.fetch = async () => jsonResponse({ status: 'unknown' });
  await assert.rejects(api.disconnectGmail('synthetic', 'connection-1'), (error) => error.code === 'invalid_response');
});

test('body-analysis-disabled error stays explicit and does not become a verdict', async (t) => {
  globalThis.fetch = async () => jsonResponse({ detail: 'gmail_body_analysis_disabled' }, 503);
  t.after(() => { globalThis.fetch = savedFetch; });
  await assert.rejects(api.analyzeGmailMessage('synthetic-token', 'connection-1', 'message-1'), (error) => {
    assert.equal(error.code, 'gmail_body_analysis_disabled');
    assert.match(api.errorMessage(error), /server operator has disabled/);
    return true;
  });
});
