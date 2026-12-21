// Overview (counts and simple charts) and "How the model decides".
import { api } from '../api';
import { Bar, Card, ErrorNote, Stat, useLoad } from '../components';
import { GRADE_CLASS, GRADE_LABEL, GRADE_MEANING, GRADES, percent } from '../labels';

export function Overview() {
  const { data, error } = useLoad((background) => api.overview(background), [], 10);
  if (error) return <ErrorNote error={error} />;
  if (!data) return <p className="muted">Loading…</p>;

  const largest = Math.max(1, ...GRADES.map((g) => data.by_predicted_grade[g]));

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Overview</h1>
          <p className="muted">How many alerts arrived, how the model graded them, and how often it agreed with the analysts.</p>
        </div>
      </div>
      <div className="grid four">
        <Stat label="Alerts received" value={data.total} />
        <Stat label="Waiting in the queue" value={data.open} />
        <Stat label="Closed by analysts" value={data.closed} />
        <Stat
          label="Model agreed with the analyst"
          value={data.agreement_rate === null ? '—' : percent(data.agreement_rate)}
          hint={data.closed ? `${data.agreed} of ${data.closed} closed alerts` : 'No alerts closed yet'}
        />
      </div>
      <div className="grid two">
        <Card title="How the model graded the alerts">
          <dl className="bars">
            {GRADES.map((g) => (
              <div key={g}>
                <dt>{GRADE_LABEL[g]}</dt>
                <dd>
                  <Bar value={(data.by_predicted_grade[g] / largest) * 100} tone={GRADE_CLASS[g]} label={`${GRADE_LABEL[g]}: ${data.by_predicted_grade[g]}`} />
                  <span>{data.by_predicted_grade[g]}</span>
                </dd>
              </div>
            ))}
          </dl>
        </Card>
        <Card title="Real attacks">
          <p>
            Missing a real attack is the worst mistake, so this is the number to watch.
          </p>
          <div className="grid three tight">
            <Stat label="Confirmed by analysts" value={data.real_attacks_confirmed} />
            <Stat label="Model caught" value={data.real_attacks_caught} />
            <Stat label="Model missed" value={data.real_attacks_missed} />
          </div>
        </Card>
      </div>
    </>
  );
}

export function HowModelDecides() {
  const { data, error } = useLoad(() => api.model(), []);
  if (error) return <ErrorNote error={error} />;
  if (!data) return <p className="muted">Loading…</p>;

  const largest = Math.max(0.0001, ...data.factors.map((f) => f.weight));

  return (
    <>
      <div className="page-head">
        <div>
          <h1>How the model decides</h1>
          <p className="muted">What the grades mean, and which facts about an alert matter most overall.</p>
        </div>
      </div>
      {data.is_placeholder && (
        <p className="note warn">
          The trained model is not connected yet. The factors below belong to simple stand-in rules used while the site is
          being built. They will be replaced by the real model's numbers.
        </p>
      )}
      <div className="grid two">
        <Card title="The three grades">
          <dl className="grades">
            {GRADES.map((g) => (
              <div key={g}>
                <dt>
                  <span className={`badge ${GRADE_CLASS[g]}`}>{GRADE_LABEL[g]}</span>
                </dt>
                <dd>{GRADE_MEANING[g]}</dd>
              </div>
            ))}
          </dl>
          <h3>Priority</h3>
          <p>
            Every alert gets a priority from 0 to 100. It is the model's estimated chance that the alert is a real attack. An
            alert with priority 80 is handled before one with priority 20.
          </p>
          {data.threshold !== undefined && (
            <>
              <h3>When an alert is called a real attack</h3>
              <p>
                As soon as the chance of a real attack reaches {percent(data.threshold)}, even if another grade is a little more
                likely. Missing a real attack costs far more than checking a false flag, so the model leans towards caution: it
                catches about 8 in 10 real attacks, and about half of its real-attack flags turn out to be something else.
              </p>
            </>
          )}
          <h3>What one alert is</h3>
          <p>Each alert in the queue is a group of related signals that a security tool has already joined into one case.</p>
        </Card>
        <Card title="What matters most">
          <dl className="bars tall">
            {data.factors.map((factor) => (
              <div key={factor.label}>
                <dt>{factor.label}</dt>
                <dd>
                  <Bar value={(factor.weight / largest) * 100} label={`${factor.label}: ${percent(factor.weight)}`} />
                  <span>{percent(factor.weight)}</span>
                </dd>
                <dd className="muted small">{factor.note}</dd>
              </div>
            ))}
          </dl>
        </Card>
      </div>
      <Card title="Good to know">
        <ul>
          <li>The model learns from alerts that security teams have already checked. It does not read log text.</li>
          <li>The model can be wrong. An analyst always makes the final call, and every verdict is recorded.</li>
          <li>Model in use: {data.name}</li>
          {data.metrics && (
            <li>
              Measured on alerts it had never seen:{' '}
              {Object.entries(data.metrics)
                .map(([name, value]) => `${name} ${percent(value)}`)
                .join(', ')}
            </li>
          )}
        </ul>
      </Card>
    </>
  );
}
