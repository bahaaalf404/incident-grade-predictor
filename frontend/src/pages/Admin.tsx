// Admin pages: users, test data, connector, activity log.
// The server refuses these for analysts; hiding the links is only for tidiness.
import { useState } from 'react';
import type { FormEvent } from 'react';
import { api } from '../api';
import type { Role, UserRow } from '../api';
import { Card, ErrorNote, Stat, useLoad } from '../components';
import { GRADES, GRADE_LABEL, actionLabel, when } from '../labels';

export function AdminUsers({ myId }: { myId: number }) {
  const { data: users, error, reload } = useLoad(() => api.users(), []);
  const [username, setUsername] = useState('');
  const [role, setRole] = useState<Role>('analyst');
  const [password, setPassword] = useState('');
  const [formError, setFormError] = useState<unknown>(null);
  const [message, setMessage] = useState('');
  const [resetting, setResetting] = useState<UserRow | null>(null);
  const [newPassword, setNewPassword] = useState('');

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
      await api.resetPassword(resetting.id, newPassword);
      setResetting(null);
      setNewPassword('');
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

export function AdminTestData() {
  const { data: overview, error, reload } = useLoad((background) => api.overview(background), [], 5);
  const [busy, setBusy] = useState<'' | 'adding' | 'clearing'>('');
  const [confirming, setConfirming] = useState(false);
  const [message, setMessage] = useState('');
  const [actionError, setActionError] = useState<unknown>(null);

  async function run(kind: 'adding' | 'clearing', action: () => Promise<string>) {
    setBusy(kind);
    setMessage('');
    setActionError(null);
    try {
      setMessage(await action());
    } catch (problem) {
      setActionError(problem);
    }
    setConfirming(false);
    setBusy('');
    reload();
  }

  const add = () =>
    run('adding', async () => {
      const { added, by_predicted_grade: grades } = await api.addTestData();
      const parts = GRADES.map((grade) => `${GRADE_LABEL[grade]}: ${grades[grade]}`).join(', ');
      return `${added} test incidents added. The model graded them as ${parts}.`;
    });

  const clear = () =>
    run('clearing', async () => {
      const { removed } = await api.clearAlerts();
      return `${removed} alerts cleared. The queue is empty.`;
    });

  const total = overview?.total ?? 0;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Test data</h1>
          <p className="muted">Fill the queue with test incidents, or empty it to start again.</p>
        </div>
      </div>
      <ErrorNote error={error ?? actionError} />
      {message && (
        <p className="note ok" role="status">
          {message}
        </p>
      )}
      <div className="grid two">
        <Card title="Add test incidents">
          <p>
            Adds 50 random incidents from the test data, which the model never saw in training. The model grades each one
            and puts it in the queue. Click again to add 50 more.
          </p>
          <button className="primary" onClick={add} disabled={busy !== ''}>
            {busy === 'adding' ? 'Adding and grading…' : 'Add 50 test incidents'}
          </button>
        </Card>

        <Card title="Clear all alerts">
          <p>Removes every alert, waiting and closed, with its verdict. Users and the activity log are kept.</p>
          {confirming ? (
            <>
              <p>
                <strong>Remove all {total} alerts? This cannot be undone.</strong>
              </p>
              <div className="row">
                <button className="danger" onClick={clear} disabled={busy !== ''}>
                  {busy === 'clearing' ? 'Clearing…' : 'Yes, clear all'}
                </button>
                <button onClick={() => setConfirming(false)} disabled={busy !== ''}>
                  Cancel
                </button>
              </div>
            </>
          ) : (
            <button className="danger" onClick={() => setConfirming(true)} disabled={busy !== '' || total === 0}>
              Clear all alerts
            </button>
          )}
        </Card>
      </div>

      <div className="grid three">
        <Stat label="Alerts on the site" value={overview ? total : '…'} />
        <Stat label="Waiting" value={overview?.open ?? '…'} />
        <Stat label="Closed" value={overview?.closed ?? '…'} />
      </div>
    </>
  );
}

export function AdminConnector() {
  const { data, error } = useLoad((background) => api.connector(background), [], 5);
  const running = Boolean(data?.enabled && (data.udp_running || data.tcp_running));

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Connector</h1>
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
