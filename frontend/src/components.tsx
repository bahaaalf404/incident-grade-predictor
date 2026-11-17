// Small building blocks shared by the pages.
import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import type { Grade } from './api';
import { messageFor } from './api';
import { GRADE_CLASS, GRADE_LABEL } from './labels';

/** A grade always shows its name in words, so nobody has to rely on colour. */
export function GradeBadge({ grade }: { grade: Grade }) {
  return <span className={`badge ${GRADE_CLASS[grade]}`}>{GRADE_LABEL[grade]}</span>;
}

/** A horizontal bar from 0 to 100. Drawn as SVG so the site needs no inline styles. */
export function Bar({ value, tone = 'accent', label }: { value: number; tone?: string; label?: string }) {
  const width = Math.max(0, Math.min(100, value));
  return (
    <svg className={`bar ${tone}`} viewBox="0 0 100 8" preserveAspectRatio="none" role="img" aria-label={label ?? `${Math.round(width)} out of 100`}>
      <rect className="bar-track" width="100" height="8" rx="4" />
      <rect className="bar-fill" width={width} height="8" rx="4" />
    </svg>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p className="note error" role="alert">
      {typeof error === 'string' ? error : messageFor(error)}
    </p>
  );
}

export function Card({ title, children, className = '' }: { title?: string; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {title && <h2>{title}</h2>}
      {children}
    </section>
  );
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="stat">
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

interface Loaded<T> {
  data: T | null;
  error: unknown;
  reload: () => void;
}

/**
 * Load something from the API, and optionally refresh it every few seconds.
 * The automatic refreshes are marked as background so they do not keep the session alive.
 */
export function useLoad<T>(load: (background: boolean) => Promise<T>, deps: unknown[], refreshSeconds = 0): Loaded<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [tick, setTick] = useState(0);
  const loader = useRef(load);
  loader.current = load;

  useEffect(() => {
    let active = true;
    const run = (background: boolean) => {
      loader.current(background).then(
        (result) => {
          if (active) {
            setData(result);
            setError(null);
          }
        },
        (problem) => {
          if (active) setError(problem);
        },
      );
    };
    run(false);
    const timer = refreshSeconds > 0 ? window.setInterval(() => run(true), refreshSeconds * 1000) : 0;
    return () => {
      active = false;
      if (timer) window.clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick, refreshSeconds]);

  return { data, error, reload: () => setTick((n) => n + 1) };
}
