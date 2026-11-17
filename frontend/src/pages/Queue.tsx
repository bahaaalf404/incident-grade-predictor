// The queue: one list, most likely real attack at the top.
import { useState } from 'react';
import { api } from '../api';
import { Bar, ErrorNote, GradeBadge, useLoad } from '../components';
import { GRADE_CLASS, percent, plainCategory, when } from '../labels';
import { navigate } from '../router';

export function Queue() {
  const [status, setStatus] = useState<'open' | 'closed'>('open');
  const { data, error } = useLoad((background) => api.alerts(status, background), [status], 5);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Alert queue</h1>
          <p className="muted">The alerts most likely to be real attacks are at the top. This list refreshes by itself.</p>
        </div>
        <div className="tabs" role="tablist">
          <button role="tab" aria-selected={status === 'open'} className={status === 'open' ? 'active' : ''} onClick={() => setStatus('open')}>
            Waiting
          </button>
          <button role="tab" aria-selected={status === 'closed'} className={status === 'closed' ? 'active' : ''} onClick={() => setStatus('closed')}>
            Closed
          </button>
        </div>
      </div>
      <ErrorNote error={error} />
      <section className="card flush">
        {data && data.items.length === 0 ? (
          <p className="empty">
            {status === 'open'
              ? 'No alerts are waiting. When the sender runs, new alerts appear here.'
              : 'No alerts have been closed yet.'}
          </p>
        ) : (
          <table>
            <thead>
              <tr>
                <th className="col-priority">Priority</th>
                <th>Model's grade</th>
                <th>Confidence</th>
                <th>Kind of alert</th>
                {status === 'closed' && <th>Analyst's verdict</th>}
                <th>{status === 'open' ? 'Received' : 'Closed'}</th>
                <th>Alert ID</th>
              </tr>
            </thead>
            <tbody>
              {data?.items.map((alert) => (
                <tr
                  key={alert.id}
                  className="clickable"
                  tabIndex={0}
                  onClick={() => navigate(`/alerts/${alert.id}`)}
                  onKeyDown={(e) => e.key === 'Enter' && navigate(`/alerts/${alert.id}`)}
                >
                  <td className="col-priority">
                    <span className="priority-number">{alert.priority}</span>
                    <Bar value={alert.priority} tone={GRADE_CLASS[alert.predicted_grade]} label={`Priority ${alert.priority} out of 100`} />
                  </td>
                  <td>
                    <GradeBadge grade={alert.predicted_grade} />
                  </td>
                  <td>{percent(alert.confidence)}</td>
                  <td>{plainCategory(alert.category)}</td>
                  {status === 'closed' && <td>{alert.analyst_grade && <GradeBadge grade={alert.analyst_grade} />}</td>}
                  <td>{when(status === 'open' ? alert.received_at : alert.closed_at)}</td>
                  <td className="mono">{alert.external_id}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      {data && data.total > data.items.length && (
        <p className="muted">
          Showing the first {data.items.length} of {data.total}.
        </p>
      )}
    </>
  );
}
