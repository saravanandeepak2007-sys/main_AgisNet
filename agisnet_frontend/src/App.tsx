import { useEffect, useState } from 'react';
import {
  Activity, Inbox, Settings2, ShieldCheck,
} from 'lucide-react';
import { AppProvider, useApp } from './context';
import { Settings } from './screens/Settings';
import { Gmail } from './screens/Gmail';
import type { Page } from './types';

const pages: Array<{ id: Page; label: string; icon: typeof Activity }> = [
  { id: 'gmail', label: 'Gmail', icon: Inbox },
  { id: 'settings', label: 'Settings', icon: Settings2 },
];

function routeFromHash(): Page {
  const route = window.location.hash.slice(1) as Page;
  return pages.some((page) => page.id === route) ? route : 'gmail';
}

function Workspace() {
  const [page, setPage] = useState<Page>(routeFromHash);
  const { apiStatus, apiError } = useApp();

  useEffect(() => {
    const onHashChange = () => setPage(routeFromHash());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const navigate = (next: Page) => {
    window.location.hash = next === 'gmail' ? '' : next;
    setPage(next);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="workspace">
      <aside className="sidebar">
        <a className="brand" href="#" onClick={() => navigate('gmail')}>
          <span className="brand-mark"><ShieldCheck size={21} /></span>
          <span><strong>AgisNet</strong><small>SECURITY WORKSPACE</small></span>
        </a>
        <nav aria-label="Main navigation">
          <span className="nav-caption">WORKSPACE</span>
          {pages.map(({ id, label, icon: Icon }) => (
            <button key={id} className={`nav-link ${page === id ? 'selected' : ''}`}
              aria-current={page === id ? 'page' : undefined} onClick={() => navigate(id)}>
              <Icon size={18} strokeWidth={1.8} /><span>{label}</span>
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <span className={`connection-dot ${apiStatus ? 'connected' : ''}`} />
          <span>{apiStatus ? 'API connected' : 'API not connected'}</span>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="mobile-brand"><ShieldCheck size={21} /> AgisNet</div>
          <div className="breadcrumb">Security workspace <span>/</span> {pages.find((item) => item.id === page)?.label}</div>
          <div className={`connection-pill ${apiStatus ? 'online' : ''}`} title={apiError ?? undefined}>
            <span className="connection-dot" />{apiStatus ? 'Connected' : 'Not connected'}
          </div>
        </header>
        <div className="page-content">
          {page === 'gmail' && <Gmail />}
          {page === 'settings' && <Settings />}
        </div>
      </main>
    </div>
  );
}

export default function App() {
  return <AppProvider><Workspace /></AppProvider>;
}
