import { useState, type FormEvent } from 'react';
import { Check, KeyRound, RefreshCw } from 'lucide-react';
import { useApp } from '../context';
import { PageHeading } from './common';

export function Settings() {
  const { token, setToken, apiStatus, apiError, refreshStatus } = useApp();
  const [draft, setDraft] = useState('');
  const [notice, setNotice] = useState('');

  function submit(event: FormEvent) {
    event.preventDefault();
    const value = draft.trim();
    if (!value) {
      setNotice('Enter a token, or use Disconnect to remove the current token.');
      return;
    }
    setToken(value);
    setDraft('');
    setNotice('Token set until you reload or close this page.');
  }

  return (
    <>
      <PageHeading eyebrow="CONFIGURATION" title="Connection settings" description="Connect this browser to an AgisNet API using an operator-issued access token." />
      <div className="settings-grid">
        <section className="panel settings-panel">
          <div className="settings-heading"><span className="tool-icon blue"><KeyRound size={19} /></span><div><h2>Backend access</h2><p>Token is sent only in the Authorization header.</p></div></div>
          <div className={`connection-summary ${apiStatus ? 'summary-online' : 'summary-offline'}`}>
            <span className="connection-dot" /><div><strong>{apiStatus ? 'Connected to AgisNet API' : 'Not connected'}</strong>
              <small>{apiStatus ? `API ${apiStatus.api_version} Â· contract ${apiStatus.contract_version}` : apiError}</small></div>
          </div>
          <form onSubmit={submit}>
            <label className="field-label" htmlFor="api-token">Access token</label>
            <input id="api-token" type="password" autoComplete="new-password" value={draft} onChange={(event) => setDraft(event.target.value)}
              placeholder={token ? 'Token is set for this tab' : 'agt1.â€¦'} />
            <p className="field-hint">This page holds the token in memory. Reloading or closing the page clears it. The proxy forwards it to the backend for authentication.</p>
            <div className="button-row">
              <button className="button button-primary" type="submit"><Check size={16} /> Save token</button>
              <button className="button button-outline" type="button" onClick={() => { setToken(''); setDraft(''); setNotice('Token removed.'); }}>
                Disconnect
              </button>
              <button className="button button-outline" type="button" onClick={() => void refreshStatus()}><RefreshCw size={15} /> Test connection</button>
            </div>
            {notice && <p className="success-note" role="status">{notice}</p>}
          </form>
        </section>


      </div>
    </>
  );
}

