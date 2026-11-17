// One alert: what the model thinks, what arrived, and the analyst's own verdict.
import { useState } from 'react';
import type { FormEvent } from 'react';
import { api } from '../api';
import type { Grade } from '../api';
import { Bar, Card, ErrorNote, GradeBadge, useLoad } from '../components';
import { fieldLabel, GRADE_CLASS, GRADE_LABEL, GRADE_MEANING, GRADES, percent, plainCategory, showValue, when } from '../labels';
import { Link } from '../router';

export function AlertDetail({ id }: { id: number }) {
  const { data: alert, error, reload } = useLoad(() => api.alert(id), [id]);
  const [grade, setGrade] = useState<Grade | ''>('');
  const [note, setNote] = useState('');
  const [saveError, setSaveError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!grade) return;
    setBusy(true);
    setSaveError(null);
    try {
      await api.verdict(id, grade, note);
      reload();
    } catch (problem) {
      setSaveError(problem);
    } finally {
      setBusy(false);
    }
  }

  if (error) {
    return (
      <>
        <Link to="/" className="back">← Back to the queue</Link>
        <ErrorNote error={error} />
      </>
    );
  }
  if (!alert) return <p className="muted">Loading…</p>;

  const agreed = alert.analyst_grade === alert.predicted_grade;

  return (
    <>
      <Link to="/" className="back">← Back to the queue</Link>
      <div className="page-head">
        <div>
          <h1>{plainCategory(alert.category)}</h1>
          <p className="muted">
            Alert <span className="mono">{alert.external_id}</span> · received {when(alert.received_at)}
            {alert.source_host && <> from {alert.source_host}</>}
          </p>
        </div>
        <span className={`pill ${alert.status}`}>{alert.status === 'open' ? 'Waiting' : 'Closed'}</span>
      </div>

      <div className="grid two">
        <Card title="What the model thinks">
          <div className="verdict-line">
            <GradeBadge grade={alert.predicted_grade} />
            <span>{percent(alert.confidence)} sure</span>
          </div>
          <p className="muted">{GRADE_MEANING[alert.predicted_grade]}</p>
          <div className="priority-big">
            <span className="priority-number">{alert.priority}</span>
            <span className="muted">priority out of 100</span>
          </div>
          <h3>Chance of each grade</h3>
          <dl className="bars">
            {GRADES.map((g) => (
              <div key={g}>
                <dt>{GRADE_LABEL[g]}</dt>
                <dd>
                  <Bar value={alert.probabilities[g] * 100} tone={GRADE_CLASS[g]} label={`${GRADE_LABEL[g]} ${percent(alert.probabilities[g])}`} />
                  <span>{percent(alert.probabilities[g])}</span>
                </dd>
              </div>
            ))}
          </dl>
          <p className="muted small">Graded by: {alert.scorer_name}</p>
        </Card>

        <Card title="Your verdict">
          {alert.status === 'closed' && alert.analyst_grade ? (
            <>
              <div className="verdict-line">
                <GradeBadge grade={alert.analyst_grade} />
                <span>
                  by {alert.closed_by} · {when(alert.closed_at)}
                </span>
              </div>
              <p className={`note ${agreed ? 'ok' : 'warn'}`}>
                {agreed ? 'The model and the analyst agreed.' : 'The model and the analyst disagreed.'}
              </p>
              {alert.analyst_note && (
                <>
                  <h3>Note</h3>
                  <p>{alert.analyst_note}</p>
                </>
              )}
            </>
          ) : (
            <form onSubmit={submit}>
              <p>After you have looked into it, what was this alert really?</p>
              <div className="choices" role="radiogroup" aria-label="Your verdict">
                {GRADES.map((g) => (
                  <label key={g} className={`choice ${grade === g ? 'selected' : ''}`}>
                    <input type="radio" name="grade" value={g} checked={grade === g} onChange={() => setGrade(g)} />
                    <span>
                      <strong>{GRADE_LABEL[g]}</strong>
                      <small>{GRADE_MEANING[g]}</small>
                    </span>
                  </label>
                ))}
              </div>
              <label>
                Note (optional)
                <textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} rows={3} />
              </label>
              <ErrorNote error={saveError} />
              <button className="primary" disabled={!grade || busy}>
                {busy ? 'Saving…' : 'Save verdict and close alert'}
              </button>
            </form>
          )}
        </Card>
      </div>

      <Card title="What arrived with the alert">
        <dl className="facts">
          {Object.entries(alert.payload).map(([key, value]) => (
            <div key={key}>
              <dt>{fieldLabel(key)}</dt>
              <dd>{key === 'category' ? plainCategory(String(value)) : showValue(value)}</dd>
            </div>
          ))}
        </dl>
      </Card>
    </>
  );
}
