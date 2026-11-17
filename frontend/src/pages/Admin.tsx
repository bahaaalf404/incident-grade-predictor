// Admin pages: users, connector and demo data, activity log.
// The server refuses these for analysts; hiding the links is only for tidiness.
import { useState } from 'react';
import type { FormEvent } from 'react';
import { api } from '../api';
import type { Role, UserRow } from '../api';
import { Card, ErrorNote, Stat, useLoad } from '../components';
import { actionLabel, when } from '../labels';

export function AdminUsers({ myId }: { myId: number }) {
  const { data: users, error, reload } = useLoad(() => api.users(), []);
  const [username, setUsername] = useState('');
  const [role, setRole] = useState<Role>('analyst');
  const [password, setPassword] = useState('');
  const [formError, setFormError] = useState<unknown>(null);
  const [message, setMessage] = useState('');
  const [resetting, setResetting] = useState<UserRow | null>(null);
  const [newPassword, setNewPassword] = useState('');
  const [resetCode, setResetCode] = useState(false);

  async function run(action: () => Promise<unknown>, done: string) {
    setFormError(null);
    setMessage('');
    try {
      await action();
      setMessage(done);
      reload();
    } catch (problem) {
      setFormError(problem);
    }
  }

  async function create(event: FormEvent) {
    event.preventDefault();
    await run(async () => {
      await api.createUser(username, role, password);
      setUsername('');
      setPassword('');
    }, 'User created. Give them the temporary password; they must change it at first sign-in.');
  }

  async function reset(event: FormEvent) {
    event.preventDefault();
    if (!resetting) return;
    await run(async () => {
      await api.resetPassword(resetting.id, newPassword, resetCode);
      setResetting(null);
      setNewPassword('');
      setResetCode(false);
    }, 'Password reset. The user must change it at next sign-in.');
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Users</h1>
          <p className="muted">Only an admin can create accounts. There is no public sign-up.</p>
        </div>
      </div>
      <ErrorNote error={error ?? formError} />
      {message && <p className="note ok">{message}</p>}

      <section className="card flush">
        <table>
          <thead>
            <tr>
              <th>Username</th>
              <th>Role</th>
              <th>Status</th>
              <th>Authenticator</th>
              <th>Last sign-in</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {users?.map((user) => (
              <tr key={user.id}>
                <td>
                  <strong>{user.username}</strong>
                  {user.id === myId && <span className="muted"> (you)</span>}
                </td>
                <td>{user.role === 'admin' ? 'Admin' : 'Analyst'}</td>
                <td>
                  {!user.is_active ? 'Disabled' : user.locked ? 'Locked' : 'Active'}
                  {user.must_change_password && <span className="muted"> · temporary password</span>}
                </td>
                <td>{user.authenticator_set ? 'Set' : 'Not set yet'}</td>
                <td>{when(user.last_login_at)}</td>
                <td className="actions">
                  <button
                    onClick={() =>
                      run(() => api.updateUser(user.id, { role: user.role === 'admin' ? 'analyst' : 'admin' }), 'Role changed.')
                    }
                    disabled={user.id === myId}
                  >
                    Make {user.role === 'admin' ? 'analyst' : 'admin'}
                  </button>
                  <button
                    onClick={() =>
                      run(
                        () => api.updateUser(user.id, { is_active: !user.is_active }),
                        user.is_active ? 'User disabled.' : 'User enabled.',
                      )
                    }
                    disabled={user.id === myId}
                  >
                    {user.is_active ? 'Disable' : 'Enable'}
                  </button>
                  <button onClick={() => setResetting(user)}>Reset password</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {resetting && (
        <Card title={`Reset password for ${resetting.username}`} className="narrow">
          <form onSubmit={reset}>
            <label>
              Temporary password (at least 12 characters)
              <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} autoComplete="new-password" minLength={12} required />
            </label>
            <label className="check">
              <input type="checkbox" checked={resetCode} onChange={(e) => setResetCode(e.target.checked)} />
              Also remove their authenticator app (use this when they lost their phone)
            </label>
            <div className="row">
              <button className="primary">Reset password</button>
              <button type="button" onClick={() => setResetting(null)}>
                Cancel
              </button>
            </div>
          </form>
        </Card>
      )}

      <Card title="Create a user" className="narrow">
        <form onSubmit={create}>
          <label>
            Username
            <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" required />
          </label>
          <label>
            Role
            <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
              <option value="analyst">Analyst: works the queue</option>
              <option value="admin">Admin: also manages users and the system</option>
            </select>
          </label>
          <label>
            Temporary password (at least 12 characters)
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" minLength={12} required />
          </label>
          <button className="primary">Create user</button>
        </form>
      </Card>
    </>
  );
}

export function AdminConnector() {
  const { data, error, reload } = useLoad((background) => api.connector(background), [], 5);
  const [confirm, setConfirm] = useState('');
  const [resetError, setResetError] = useState<unknown>(null);
  const [message, setMessage] = useState('');

  async function reset(event: FormEvent) {
    event.preventDefault();
    setResetError(null);
    setMessage('');
    try {
      const result = await api.resetDemo(confirm);
      setMessage(`${result.removed} alerts removed. The queue is empty.`);
      setConfirm('');
      reload();
    } catch (problem) {
      setResetError(problem);
    }
  }

  const running = Boolean(data?.enabled && (data.udp_running || data.tcp_running));

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Connector and demo data</h1>
          <p className="muted">The connector receives alerts over syslog, the way a SIEM forwards them.</p>
        </div>
        <span className={`pill ${running ? 'open' : 'closed'}`}>{running ? 'Connector running' : 'Connector stopped'}</span>
      </div>
      <ErrorNote error={error} />
      {data?.enabled && (
        <>
          <div className="grid four">
            <Stat label="Messages received" value={data.received ?? 0} hint="Since the site started" />
            <Stat label="Alerts accepted" value={data.accepted ?? 0} />
            <Stat label="Refused (not valid)" value={data.rejected ?? 0} />
            <Stat label="Already seen" value={data.duplicates ?? 0} />
          </div>
          <Card title="Connection details">
            <dl className="facts">
              <div>
                <dt>Format</dt>
                <dd>Syslog (RFC 5424) with a JSON body</dd>
              </div>
              <div>
                <dt>Port</dt>
                <dd>{data.port}</dd>
              </div>
              <div>
                <dt>UDP</dt>
                <dd>{data.udp_running ? 'Listening' : 'Not listening'}</dd>
              </div>
              <div>
                <dt>TCP</dt>
                <dd>{data.tcp_running ? 'Listening' : 'Not listening'}</dd>
              </div>
              <div>
                <dt>Last message</dt>
                <dd>{when(data.last_received_at)}</dd>
              </div>
              <div>
                <dt>Last problem</dt>
                <dd>{data.last_error || 'None'}</dd>
              </div>
            </dl>
          </Card>
        </>
      )}
      {data && !data.enabled && <p className="note warn">The connector is switched off in the site settings.</p>}

      <Card title="Reset demo data" className="narrow">
        <p>
          This removes every alert, waiting and closed, so a demo can start from an empty queue. Users and the activity log
          are kept. It cannot be undone.
        </p>
        <form onSubmit={reset}>
          <label>
            Type RESET to confirm
            <input value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off" />
          </label>
          <ErrorNote error={resetError} />
          {message && <p className="note ok">{message}</p>}
          <button className="danger" disabled={confirm !== 'RESET'}>
            Remove all alerts
          </button>
        </form>
      </Card>
    </>
  );
}

export function AdminActivity() {
  const [offset, setOffset] = useState(0);
  const { data, error } = useLoad(() => api.activity(offset), [offset]);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Activity log</h1>
          <p className="muted">Sign-ins and actions, newest first.</p>
        </div>
      </div>
      <ErrorNote error={error} />
      <section className="card flush">
        <table>
          <thead>
            <tr>
              <th>When</th>
              <th>Who</th>
              <th>What</th>
              <th>Details</th>
              <th>From address</th>
            </tr>
          </thead>
          <tbody>
            {data?.items.map((row) => (
              <tr key={row.id}>
                <td>{when(row.at)}</td>
                <td>{row.username || '—'}</td>
                <td>{actionLabel(row.action)}</td>
                <td>{row.detail}</td>
                <td className="mono">{row.ip}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      {data && (
        <div className="row">
          <button onClick={() => setOffset(Math.max(0, offset - 50))} disabled={offset === 0}>
            Newer
          </button>
          <button onClick={() => setOffset(offset + 50)} disabled={offset + 50 >= data.total}>
            Older
          </button>
          <span className="muted">
            {data.total === 0 ? 'Nothing yet' : `${offset + 1} to ${Math.min(offset + 50, data.total)} of ${data.total}`}
          </span>
        </div>
      )}
    </>
  );
}
