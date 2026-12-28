// Plain-language names for everything the audience sees.
import type { Grade } from './api';

export const GRADES: Grade[] = ['TruePositive', 'BenignPositive', 'FalsePositive'];

export const GRADE_LABEL: Record<Grade, string> = {
  TruePositive: 'Real attack',
  BenignPositive: 'Harmless',
  FalsePositive: 'False alarm',
};

export const GRADE_MEANING: Record<Grade, string> = {
  TruePositive: 'Someone really is attacking. This needs action.',
  BenignPositive: 'The activity really happened, but it was allowed. For example, a planned security test.',
  FalsePositive: 'The security tool raised the alert by mistake. Nothing happened.',
};

export const GRADE_CLASS: Record<Grade, string> = {
  TruePositive: 'tp',
  BenignPositive: 'bp',
  FalsePositive: 'fp',
};

const FIELD_LABEL: Record<string, string> = {
  incident_id: 'Alert ID',
  category: 'Kind of alert',
  first_seen: 'First seen',
  last_seen: 'Last seen',
  org_id: 'Organisation (scrambled ID)',
  detector_id: 'Detector (scrambled ID)',
  alert_title_id: 'Alert title (scrambled ID)',
  alert_count: 'Related alerts',
  evidence_count: 'Pieces of evidence',
  detector_count: 'Different detectors',
  alert_title_count: 'Different alert titles',
  category_count: 'Different kinds of alert',
  entity_type_count: 'Different kinds of evidence',
  device_count: 'Devices',
  ip_count: 'IP addresses',
  account_count: 'User accounts',
  file_count: 'Files',
  url_count: 'Web addresses',
  email_count: 'Emails',
  country_count: 'Countries',
  impacted_share: 'Evidence marked as impacted',
  mitre_share: 'Evidence with an attack technique (MITRE)',
  suspicious_share: 'Evidence marked as suspicious',
  malicious_share: 'Evidence judged malicious by the security tool',
  threat_family_share: 'Evidence with a known threat family',
  category_shares: 'Kinds of alert in the incident',
  entity_type_shares: 'What is involved',
};

export function fieldLabel(key: string): string {
  return FIELD_LABEL[key] ?? key.replace(/_/g, ' ');
}

/** "InitialAccess" becomes "Initial access". */
export function plainCategory(category: string): string {
  const spaced = category.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

export function percent(value: number): string {
  return Math.round(value * 100) + '%';
}

export function when(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  return new Date(iso).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' });
}

export function showValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return 'Not given';
  if (Array.isArray(value)) return value.length ? value.join(', ') : 'None';
  if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(value)) return when(value);
  return String(value);
}

/** A share (0 to 1) as a percentage; a set of shares as "Name 50%, Other 25%", largest first. */
export function showField(key: string, value: unknown): string {
  if (key === 'category') return plainCategory(String(value));
  if (key.endsWith('_share') && typeof value === 'number') return percent(value);
  if (key.endsWith('_shares') && value && typeof value === 'object') {
    const parts = Object.entries(value as Record<string, number>)
      .sort((a, b) => b[1] - a[1])
      .map(([name, share]) => `${plainCategory(name)} ${percent(share)}`);
    return parts.length ? parts.join(', ') : 'None';
  }
  return showValue(value);
}

const ACTION_LABEL: Record<string, string> = {
  signed_in: 'Signed in',
  signed_out: 'Signed out',
  sign_in_failed: 'Sign-in failed',
  sign_in_blocked: 'Sign-in blocked',
  code_failed: 'Wrong authenticator code',
  account_locked: 'Account locked',
  authenticator_added: 'Authenticator app added',
  password_changed: 'Password changed',
  password_change_failed: 'Password change failed',
  password_reset: 'Password reset by admin',
  user_created: 'User created',
  user_enabled: 'User enabled',
  user_disabled: 'User disabled',
  role_changed: 'Role changed',
  alert_closed: 'Alert closed',
  demo_data_reset: 'All alerts cleared',
  test_data_added: 'Test incidents added',
};

export function actionLabel(action: string): string {
  return ACTION_LABEL[action] ?? action.replace(/_/g, ' ');
}
