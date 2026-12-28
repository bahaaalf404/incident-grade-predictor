import { useCallback, useEffect, useRef, useState } from 'react';
import { api, setCsrf, setSignedOutHandler } from './api';
import type { Me } from './api';
import { useLoad } from './components';
import { AdminActivity, AdminConnector, AdminTestData, AdminUsers } from './pages/Admin';
import { AlertDetail } from './pages/AlertDetail';
import { HowModelDecides, Overview } from './pages/Insight';
import { Queue } from './pages/Queue';
import { ChangePassword, SignIn } from './pages/SignIn';
import { Link, navigate, usePath } from './router';

type View = { kind: 'loading' } | { kind: 'signedOut'; notice?: string } | { kind: 'session'; me: Me };

export function App() {
  const [view, setView] = useState<View>({ kind: 'loading' });

  const adoptSession = useCallback((me: Me) => {
    setCsrf(me.csrf);
    setView({ kind: 'session', me });
  }, []);

  const refresh = useCallback(() => {
    // Not signed in yet: try the demo account (if the site allows it), else show the sign-in page.
    api
      .me()
      .catch(async (problem) => {
        const { auto_sign_in } = await api.signInOptions();
        if (!auto_sign_in) throw problem;
        return api.autoSignIn();
      })
      .then(adoptSession, () => setView({ kind: 'signedOut' }));
  }, [adoptSession]);

  useEffect(() => {
    refresh();
    setSignedOutHandler(() => {
      setCsrf('');
      setView({ kind: 'signedOut', notice: 'You were signed out. Please sign in again.' });
    });
    return () => setSignedOutHandler(null);
  }, [refresh]);

  const signOut = useCallback(async (notice?: string) => {
    try {
      await api.logout();
    } catch {
      // Already signed out on the server: nothing more to do.
    }
    setCsrf('');
    setView({ kind: 'signedOut', notice });
    navigate('/');
  }, []);

  if (view.kind === 'loading') return <p className="muted centre">Loading…</p>;
  if (view.kind === 'signedOut') return <SignIn notice={view.notice} onDone={adoptSession} />;

  const { me } = view;
  if (me.must_change_password) return <ChangePassword forced onDone={refresh} />;
  return <Shell me={me} onSignOut={signOut} />;
}

/** Sign out after a period with no mouse or keyboard activity. */
function useIdleSignOut(minutes: number, onIdle: () => void) {
  const last = useRef(Date.now());
  const callback = useRef(onIdle);
  callback.current = onIdle;

  useEffect(() => {
    const touch = () => {
      last.current = Date.now();
    };
    const events = ['mousemove', 'mousedown', 'keydown', 'scroll', 'touchstart'];
    events.forEach((name) => window.addEventListener(name, touch, { passive: true }));
    const timer = window.setInterval(() => {
      if (Date.now() - last.current > minutes * 60_000) callback.current();
    }, 15_000);
    return () => {
      events.forEach((name) => window.removeEventListener(name, touch));
      window.clearInterval(timer);
    };
  }, [minutes]);
}

function Shell({ me, onSignOut }: { me: Me; onSignOut: (notice?: string) => void }) {
  const path = usePath();
  const isAdmin = me.user.role === 'admin';
  const { data: model } = useLoad(() => api.model(), []);
  useIdleSignOut(me.idle_minutes, () => onSignOut(`You were signed out after ${me.idle_minutes} minutes without activity.`));

  const links: [string, string][] = [
    ['/', 'Queue'],
    ['/overview', 'Overview'],
    ['/model', 'How the model decides'],
  ];
  const adminLinks: [string, string][] = [
    ['/admin/users', 'Users'],
    ['/admin/test-data', 'Test data'],
    ['/admin/connector', 'Connector'],
    ['/admin/activity', 'Activity log'],
  ];
  const isActive = (to: string) => (to === '/' ? path === '/' || path.startsWith('/alerts/') : path.startsWith(to));

  let page;
  const alertMatch = /^\/alerts\/(\d+)$/.exec(path);
  if (path === '/') page = <Queue />;
  else if (alertMatch) page = <AlertDetail id={Number(alertMatch[1])} />;
  else if (path === '/overview') page = <Overview />;
  else if (path === '/model') page = <HowModelDecides />;
  else if (path === '/account') page = <ChangePassword forced={false} onDone={() => undefined} />;
  else if (path.startsWith('/admin/') && !isAdmin) page = <p className="note warn">This page is for admins only.</p>;
  else if (path === '/admin/users') page = <AdminUsers myId={me.user.id} />;
  else if (path === '/admin/test-data') page = <AdminTestData />;
  else if (path === '/admin/connector') page = <AdminConnector />;
  else if (path === '/admin/activity') page = <AdminActivity />;
  else page = <p className="note warn">That page does not exist.</p>;

  return (
    <>
      <header className="top">
        <div className="top-inner">
          <Link to="/" className="brand">
            <img src="/favicon.svg" alt="" width="28" height="28" />
            Incident Grade Predictor
          </Link>
          <nav aria-label="Main">
            {links.map(([to, label]) => (
              <Link key={to} to={to} className={isActive(to) ? 'active' : ''}>
                {label}
              </Link>
            ))}
            {isAdmin && <span className="nav-sep" aria-hidden="true" />}
            {isAdmin &&
              adminLinks.map(([to, label]) => (
                <Link key={to} to={to} className={isActive(to) ? 'active' : ''}>
                  {label}
                </Link>
              ))}
          </nav>
          <div className="who">
            <Link to="/account" className={path === '/account' ? 'active' : ''}>
              {me.user.username} · {isAdmin ? 'Admin' : 'Analyst'}
            </Link>
            <button onClick={() => onSignOut()}>Sign out</button>
          </div>
        </div>
      </header>
      {model?.is_placeholder && (
        <div className="banner" role="status">
          Demo build: the trained model is not connected yet. Grades and priorities come from simple stand-in rules.
        </div>
      )}
      <main className="page">{page}</main>
    </>
  );
}
