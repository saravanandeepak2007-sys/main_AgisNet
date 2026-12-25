import { useCallback, useEffect, useMemo, useState } from 'react';
import { ExternalLink, RefreshCw, Search, ShieldAlert, Unplug } from 'lucide-react';
import {
  analyzeGmailMessage, disconnectGmail, errorMessage, getGmailConnections, getGmailMessages,
  setGmailConsent, startGmailOAuth, syncGmail,
} from '../api';
import type { GmailConnection, GmailMessage } from '../types';
import { useApp } from '../context';
import { PageHeading, ResultCard } from './common';

export function Gmail() {
  const { token } = useApp();
  const session = useMemo(() => crypto.randomUUID(), [token]);
  return <GmailSession key={session} token={token} />;
}

function GmailSession({ token }: { token: string }) {
  const [connections, setConnections] = useState<GmailConnection[]>([]);
  const [messages, setMessages] = useState<Record<string, GmailMessage[]>>({});
  const [pageTokens, setPageTokens] = useState<Record<string, string | null>>({});
  const [authorizationUrl, setAuthorizationUrl] = useState('');
  const [readOnlyConsent, setReadOnlyConsent] = useState(false);
  const [search, setSearch] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const refresh = useCallback(async () => {
    if (!token) { setConnections([]); setMessages({}); return; }
    setBusy(true);
    setError('');
    try {
      const rows = await getGmailConnections(token);
      const messagePages = await Promise.all(rows.map(async (connection) => [
        connection.id,
        connection.status === 'connected' ? await getGmailMessages(token, connection.id, search) : { messages: [], next_page_token: null },
      ] as const));
      setConnections(rows);
      setAuthorizationUrl('');
      setMessages(Object.fromEntries(messagePages.map(([id, page]) => [id, page.messages])));
      setPageTokens(Object.fromEntries(messagePages.map(([id, page]) => [id, page.next_page_token])));
      return rows;
    } catch (failure) {
      setConnections([]);
      setMessages({});
      setPageTokens({});
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }, [search, token]);

  useEffect(() => {
    const timer = window.setTimeout(() => { void refresh(); }, search ? 250 : 0);
    return () => window.clearTimeout(timer);
  }, [refresh, search]);

  async function connect() {
    if (!readOnlyConsent) return;
    if (!token) { setError('Add an operator-issued backend access token in Settings first.'); return; }
    setBusy(true); setError(''); setNotice('');
    setAuthorizationUrl('');
    try {
      setAuthorizationUrl(await startGmailOAuth(token));
      setReadOnlyConsent(false);
    }
    catch (failure) { setError(errorMessage(failure)); }
    finally { setBusy(false); }
  }

  async function changeConsent(connectionId: string, type: 'full-content' | 'cloud-analysis' | 'external-url-analysis', enabled: boolean) {
    setBusy(true); setError(''); setNotice('');
    try {
      const updated = await setGmailConsent(token, connectionId, type, enabled);
      setConnections((previous) => previous.map((row) => row.id === updated.id ? updated : row));
      setMessages((previous) => ({ ...previous, [connectionId]: [] }));
      setPageTokens((previous) => ({ ...previous, [connectionId]: null }));
      const page = await getGmailMessages(token, connectionId, search);
      setMessages((previous) => ({ ...previous, [connectionId]: page.messages }));
      setPageTokens((previous) => ({ ...previous, [connectionId]: page.next_page_token }));
      setNotice('Gmail consent setting updated.');
    } catch (failure) { setError(errorMessage(failure)); }
    finally { setBusy(false); }
  }

  async function sync(connectionId: string) {
    setBusy(true); setError(''); setNotice('');
    try {
      await syncGmail(token, connectionId);
      const account = (await refresh())?.find((row) => row.id === connectionId);
      if (account?.status === 'connected' && account.sync_status === 'metadata_only') {
        setNotice('Gmail metadata synchronization completed.');
      } else if (account?.sync_status === 'partial') {
        setNotice('More metadata is available. Sync again to continue.');
      }
    } catch (failure) { setError(errorMessage(failure)); }
    finally { setBusy(false); }
  }

  async function analyze(connectionId: string, messageId: string) {
    setBusy(true); setError(''); setNotice('');
    setMessages((previous) => ({
      ...previous,
      [connectionId]: (previous[connectionId] ?? []).map((message) => message.id === messageId
        ? { ...message, analysis_result: null, analysis_status: 'not_requested' } : message),
    }));
    try {
      const analyzed = await analyzeGmailMessage(token, connectionId, messageId);
      setMessages((previous) => ({
        ...previous,
        [connectionId]: (previous[connectionId] ?? []).map((message) => message.id === messageId ? analyzed : message),
      }));
    } catch (failure) { setError(errorMessage(failure)); }
    finally { setBusy(false); }
  }

  async function loadMore(connectionId: string) {
    const pageToken = pageTokens[connectionId];
    if (!pageToken) return;
    setBusy(true); setError('');
    try {
      const page = await getGmailMessages(token, connectionId, search, pageToken);
      setMessages((previous) => ({ ...previous, [connectionId]: [...(previous[connectionId] ?? []), ...page.messages] }));
      setPageTokens((previous) => ({ ...previous, [connectionId]: page.next_page_token }));
    } catch (failure) { setError(errorMessage(failure)); }
    finally { setBusy(false); }
  }

  async function disconnect(connectionId: string) {
    setBusy(true); setError(''); setNotice('');
    try {
      const status = await disconnectGmail(token, connectionId);
      setAuthorizationUrl('');
      setMessages((previous) => ({ ...previous, [connectionId]: [] }));
      setNotice(status === 'disconnected' ? 'Gmail disconnected. AgisNet deleted its local email records.'
        : 'Local sync stopped. Google token revocation is pending and will be retried.');
      await refresh();
    } catch (failure) { setError(errorMessage(failure)); }
    finally { setBusy(false); }
  }

  const visibleMessages = useMemo(() =>
    Object.entries(messages).flatMap(([connectionId, rows]) => rows.map((message) => ({ connectionId, message }))), [messages]);

  return (
    <>
      <PageHeading eyebrow="MAILBOX PROTECTION" title="Gmail" description="Connect read-only Gmail, sync metadata, and analyze one selected message after explicit consent." />
      <section className="panel gmail-intro">
        <div className="settings-heading"><span className="tool-icon blue"><ShieldAlert size={19} /></span><div>
          <h2>Metadata sync stays separate from body analysis</h2>
          <p>AgisNet never asks for your Google password. Body analysis is off by default. Attachment isolation depends on Gmail correctly identifying and returning only the requested text parts. Links are never opened.</p>
        </div></div>
        <label className="gmail-consent">
          <input type="checkbox" checked={readOnlyConsent} disabled={busy || !token}
            onChange={(event) => setReadOnlyConsent(event.target.checked)} />
          <span><strong>Allow read-only Gmail access</strong>
            <small>Google grants access to read mail. AgisNet syncs metadata and requires separate permission to analyze message text.</small></span>
        </label>
        <div className="button-row">
          <button className="button button-primary" type="button" onClick={() => void connect()} disabled={busy || !token || !readOnlyConsent}>Connect Gmail</button>
          <button className="button button-outline" type="button" onClick={() => void refresh()} disabled={busy}><RefreshCw size={15} /> Refresh</button>
        </div>
        {authorizationUrl && <p className="success-note">Continue the Google read-only authorization, then return here and refresh connection status. <a href={authorizationUrl} target="_blank" rel="noreferrer">Continue to Google <ExternalLink size={13} /></a></p>}
        {error && <p className="error-box" role="alert">{error}</p>}
        {notice && <p className="success-note" role="status">{notice}</p>}
        {busy && <p className="field-hint" role="status">Working with Gmail…</p>}
      </section>

      {busy && <p role="status">Updating Gmail…</p>}
      {!busy && !error && connections.length === 0 && <section className="panel gmail-empty"><h2>No connected Gmail accounts</h2><p>Connect Gmail to synchronize message metadata. No email body is fetched during synchronization.</p></section>}

      {connections.map((connection) => (
        <section className="panel gmail-account" key={connection.id}>
          <div className="gmail-account-heading">
            <div><span className="eyebrow">CONNECTED ACCOUNT</span><h2>{connection.account_email}</h2><p>Connection: {connection.status} · Sync: {connection.sync_status}</p></div>
            <button className="button button-danger-ghost" type="button" onClick={() => void disconnect(connection.id)} disabled={busy}><Unplug size={15} /> Disconnect</button>
          </div>
          {connection.status === 'reauth_required' && <p role="alert">Use Connect Gmail to reconnect this account.</p>}
          {connection.last_error_code && <p className="error-box">Latest status: {connection.last_error_code}</p>}
          <div className="gmail-consents">
            <label className="gmail-consent"><input type="checkbox" checked={connection.full_content_consent} disabled={busy || connection.status !== 'connected'}
              onChange={(event) => void changeConsent(connection.id, 'full-content', event.target.checked)} />
              <span><strong>Allow full message reads</strong><small>Off by default. Message text is requested only after you press Analyze on a message.</small></span>
            </label>
            <label className="gmail-consent"><input type="checkbox" checked={connection.cloud_analysis_consent} disabled={busy || connection.status !== 'connected' || !connection.full_content_consent}
              onChange={(event) => void changeConsent(connection.id, 'cloud-analysis', event.target.checked)} />
              <span><strong>Allow Gemini email-text analysis</strong><small>Separate consent. If enabled and configured, the selected message text is sent to Google Gemini.</small></span>
            </label>
            <label className="gmail-consent"><input type="checkbox" checked={connection.external_url_analysis_consent} disabled={busy || connection.status !== 'connected' || !connection.full_content_consent}
              onChange={(event) => void changeConsent(connection.id, 'external-url-analysis', event.target.checked)} />
              <span><strong>Allow external URL reputation checks</strong><small>Separate consent. URLs extracted from a message you analyze may be sent to configured providers. Message text is not shared by this switch.</small></span>
            </label>
          </div>
          <button className="button button-outline" type="button" onClick={() => void sync(connection.id)} disabled={busy || connection.status !== 'connected'}><RefreshCw size={15} /> Sync metadata</button>
        </section>
      ))}

      {connections.length > 0 && <section className="panel gmail-message-panel">
        <div className="gmail-message-heading"><div><span className="eyebrow">MESSAGE METADATA</span><h2>Choose a message to analyze</h2><p>Pressing Analyze is the per-message action that can request text, subject to server and account consent.</p></div>
          <label className="gmail-search"><Search size={15} /><input aria-label="Search synchronized Gmail metadata" disabled={busy} value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search sender or subject" /></label>
        </div>
        {visibleMessages.length === 0 && <p className="field-hint">No matching synchronized messages are currently loaded.</p>}
        <div className="gmail-message-list">{visibleMessages.map(({ connectionId, message }) => {
          const connection = connections.find((row) => row.id === connectionId);
          return <article className="gmail-message" key={`${connectionId}-${message.id}`}>
            <div className="gmail-message-top"><div><h3>{message.subject?.trim() || '(no subject)'}</h3><p>From {message.sender || 'Unknown sender'} · {message.received_at || 'Date unavailable'}</p><small>Status: {message.analysis_status} · Content: {message.completeness}</small></div>
              <button className="button button-primary" type="button" onClick={() => void analyze(connectionId, message.id)} disabled={busy || !connection?.full_content_consent || connection.status !== 'connected'}>Analyze</button></div>
            {message.analysis_result && <ResultCard result={message.analysis_result} title="Gmail analysis" />}
          </article>;
        })}</div>
        {Object.entries(pageTokens).filter(([, pageToken]) => pageToken).map(([connectionId]) => (
          <button className="button button-outline" type="button" key={connectionId} onClick={() => void loadMore(connectionId)} disabled={busy}>
            Load more messages
          </button>
        ))}
      </section>}
    </>
  );
}
