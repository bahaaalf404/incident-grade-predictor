// Sign-in: password first, then the authenticator code. Also the forced password change.
import { useEffect, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { api, setCsrf } from '../api';
import type { Me } from '../api';
import { ErrorNote } from '../components';

function Frame({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="signin">
      <div className="signin-brand">
        <img src="/favicon.svg" alt="" width="40" height="40" />
        <span>Incident Grade Predictor</span>
      </div>
      <section className="card signin-card">
        <h1>{title}</h1>
        {children}
      </section>
      <p className="signin-foot">Accounts are created by the admin. There is no public sign-up.</p>
    </main>
  );
}

export function SignIn({ notice, onDone }: { notice?: string; onDone: (me: Me) => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const me = await api.login(username, password);
      setCsrf(me.csrf);
      onDone(me);
    } catch (problem) {
      setError(problem);
      setPassword('');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Frame title="Sign in">
      {notice && <p className="note info">{notice}</p>}
      <form onSubmit={submit}>
        <label>
          Username
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoFocus required />
        </label>
        <label>
          Password
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </label>
        <ErrorNote error={error} />
        <button className="primary wide" disabled={busy}>
          {busy ? 'Checking…' : 'Continue'}
        </button>
      </form>
    </Frame>
  );
}

export function SecondStep({ me, onDone, onCancel }: { me: Me; onDone: (me: Me) => void; onCancel: () => void }) {
  const enrolling = me.next === 'enroll';
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (enrolling) api.totpSetup().then(setSetup, setError);
  }, [enrolling]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const next = enrolling ? await api.totpEnable(code) : await api.totpVerify(code);
      setCsrf(next.csrf);
      onDone(next);
    } catch (problem) {
      setError(problem);
      setCode('');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Frame title={enrolling ? 'Add your authenticator app' : 'Enter your code'}>
      {enrolling ? (
        <>
          <p>
            This site asks for a second step at every sign-in. Open an authenticator app on your phone (for example
            Microsoft Authenticator or Google Authenticator) and scan this square.
          </p>
          {setup ? (
            <div className="qr">
              <QRCodeSVG value={setup.uri} size={176} marginSize={2} />
              <p className="muted">
                Cannot scan? Type this key into the app instead:
                <br />
                <code>{setup.secret}</code>
              </p>
            </div>
          ) : (
            !error && <p className="muted">Preparing…</p>
          )}
        </>
      ) : (
        <p>
          Open your authenticator app and type the 6-digit code for <strong>{me.user.username}</strong>.
        </p>
      )}
      <form onSubmit={submit}>
        <label>
          6-digit code
          <input
            className="code"
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
            inputMode="numeric"
            autoComplete="one-time-code"
            autoFocus
            required
          />
        </label>
        <ErrorNote error={error} />
        <button className="primary wide" disabled={busy || code.length !== 6}>
          {busy ? 'Checking…' : 'Sign in'}
        </button>
      </form>
      <button className="link" onClick={onCancel}>
        Use a different account
      </button>
    </Frame>
  );
}

export function ChangePassword({ forced, onDone }: { forced: boolean; onDone: () => void }) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setSaved(false);
    if (next !== again) {
      setError('The two new passwords are not the same.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.changePassword(current, next);
      setCurrent('');
      setNext('');
      setAgain('');
      setSaved(true);
      onDone();
    } catch (problem) {
      setError(problem);
    } finally {
      setBusy(false);
    }
  }

  const form = (
    <form onSubmit={submit}>
      {forced && <p>Your password was set by the admin. Choose your own before you continue.</p>}
      <label>
        Current password
        <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />
      </label>
      <label>
        New password (at least 12 characters)
        <input type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" minLength={12} required />
      </label>
      <label>
        New password again
        <input type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" required />
      </label>
      <ErrorNote error={error} />
      {saved && <p className="note ok">Password changed.</p>}
      <button className="primary" disabled={busy}>
        {busy ? 'Saving…' : 'Change password'}
      </button>
    </form>
  );

  if (forced) return <Frame title="Choose a new password">{form}</Frame>;
  return (
    <section className="card narrow">
      <h2>Change password</h2>
      {form}
    </section>
  );
}
