// All talk with the API goes through this file.

export type Grade = 'TruePositive' | 'BenignPositive' | 'FalsePositive';
export type Role = 'analyst' | 'admin';

export interface Me {
  stage: 'password' | 'full';
  user: { id: number; username: string; role: Role };
  must_change_password: boolean;
  csrf: string;
  idle_minutes: number;
}

export interface AlertRow {
  id: number;
  external_id: string;
  received_at: string;
  category: string;
  predicted_grade: Grade;
  confidence: number;
  priority: number;
  status: 'open' | 'closed';
  analyst_grade: Grade | null;
  closed_by: string | null;
  closed_at: string | null;
}

export interface AlertFull extends AlertRow {
  source_host: string;
  probabilities: Record<Grade, number>;
  payload: Record<string, unknown>;
  analyst_note: string;
  scorer_name: string;
}

export interface Overview {
  total: number;
  open: number;
  closed: number;
  by_predicted_grade: Record<Grade, number>;
  by_analyst_grade: Record<Grade, number>;
  agreed: number;
  agreement_rate: number | null;
  real_attacks_confirmed: number;
  real_attacks_caught: number;
  real_attacks_missed: number;
  scorer_is_placeholder: boolean;
}

export interface ModelInfo {
  name: string;
  is_placeholder: boolean;
  trained_on: string | null;
  metrics: Record<string, number> | null;
  threshold?: number;
  factors: { label: string; weight: number; note: string }[];
}

export interface UserRow {
  id: number;
  username: string;
  role: Role;
  is_active: boolean;
  must_change_password: boolean;
  locked: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface Connector {
  enabled: boolean;
  host?: string;
  port?: number;
  udp_running?: boolean;
  tcp_running?: boolean;
  received?: number;
  accepted?: number;
  duplicates?: number;
  rejected?: number;
  dropped?: number;
  last_received_at?: string | null;
  last_error?: string;
}

export interface ActivityRow {
  id: number;
  at: string;
  username: string;
  action: string;
  detail: string;
  ip: string;
}

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

// The CSRF token is kept in memory only. It is sent with every request that changes something.
let csrfToken = '';
let onSignedOut: ((code: string) => void) | null = null;

export function setCsrf(token: string): void {
  csrfToken = token;
}

export function setSignedOutHandler(handler: ((code: string) => void) | null): void {
  onSignedOut = handler;
}

interface Options {
  autoSignIn?: boolean; // sign-in without a password (demo setting)
  background?: boolean; // automatic refresh: does not count as user activity
  quiet?: boolean; // do not treat "not signed in" as a sign-out event
}

async function request<T>(method: string, path: string, body?: unknown, options: Options = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken;
  if (options.background) headers['X-Background'] = '1';
  if (options.autoSignIn) headers['X-Auto-Sign-In'] = '1';

  let response: Response;
  try {
    response = await fetch('/api' + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
    });
  } catch {
    throw new ApiError(0, 'network');
  }

  let data: unknown = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const detail = (data as { detail?: unknown } | null)?.detail;
    const code = typeof detail === 'string' ? detail : 'invalid_input';
    const signedOut = response.status === 401 && (code === 'not_signed_in' || code === 'session_expired');
    if (signedOut && !options.quiet && onSignedOut) onSignedOut(code);
    throw new ApiError(response.status, code);
  }
  return data as T;
}

const MESSAGES: Record<string, string> = {
  network: 'The site could not be reached. Check that it is running and try again.',
  invalid_credentials: 'The username or password is not correct.',
  account_locked: 'This account is locked after too many wrong attempts. Wait 15 minutes or ask the admin.',
  not_signed_in: 'Please sign in.',
  session_expired: 'You were signed out. Please sign in again.',
  second_step_required: 'Please sign in again.',
  csrf_failed: 'The page is out of date. Reload it and try again.',
  password_change_required: 'Choose a new password before you continue.',
  password_too_short: 'Use at least 12 characters.',
  password_too_long: 'Use 128 characters at most.',
  password_same_as_username: 'The password must not be the same as the username.',
  password_not_changed: 'The new password must be different from the current one.',
  username_invalid: 'Use 3 to 32 characters: small letters, numbers, dot, dash or underscore.',
  username_taken: 'That username already exists.',
  admin_only: 'This page is for admins only.',
  cannot_change_yourself: 'You cannot disable your own account or remove your own admin role.',
  last_admin: 'This is the only active admin. Make another admin first.',
  already_closed: 'This alert is already closed.',
  not_found: 'That item does not exist.',
  confirmation_required: 'Please confirm first.',
  test_data_missing: 'The file with test incidents is not on this copy of the site.',
  test_data_used_up: 'All test incidents are already on the site. Clear the alerts to use them again.',
  invalid_input: 'Something in the form is not valid. Check it and try again.',
};

export function messageFor(error: unknown): string {
  if (error instanceof ApiError) return MESSAGES[error.code] ?? 'Something went wrong. Please try again.';
  return 'Something went wrong. Please try again.';
}

export const api = {
  me: () => request<Me>('GET', '/auth/me', undefined, { quiet: true }),
  signInOptions: () => request<{ auto_sign_in: boolean }>('GET', '/auth/options', undefined, { quiet: true }),
  autoSignIn: () => request<Me>('POST', '/auth/auto', undefined, { quiet: true, autoSignIn: true }),
  login: (username: string, password: string) =>
    request<Me>('POST', '/auth/login', { username, password }, { quiet: true }),
  changePassword: (current_password: string, new_password: string) =>
    request<{ ok: boolean }>('POST', '/auth/change-password', { current_password, new_password }),
  logout: () => request<{ ok: boolean }>('POST', '/auth/logout', undefined, { quiet: true }),

  alerts: (status: 'open' | 'closed', background = false) =>
    request<{ total: number; items: AlertRow[] }>('GET', `/alerts?status=${status}&limit=100`, undefined, {
      background,
    }),
  alert: (id: number) => request<AlertFull>('GET', `/alerts/${id}`),
  verdict: (id: number, grade: Grade, note: string) =>
    request<AlertFull>('POST', `/alerts/${id}/verdict`, { grade, note }),
  overview: (background = false) => request<Overview>('GET', '/overview', undefined, { background }),
  model: () => request<ModelInfo>('GET', '/model'),

  users: () => request<UserRow[]>('GET', '/admin/users'),
  createUser: (username: string, role: Role, password: string) =>
    request<UserRow>('POST', '/admin/users', { username, role, password }),
  updateUser: (id: number, change: { role?: Role; is_active?: boolean }) =>
    request<UserRow>('PATCH', `/admin/users/${id}`, change),
  resetPassword: (id: number, new_password: string) =>
    request<UserRow>('POST', `/admin/users/${id}/reset-password`, { new_password }),
  connector: (background = false) => request<Connector>('GET', '/admin/connector', undefined, { background }),
  clearAlerts: () => request<{ removed: number }>('POST', '/admin/demo/reset', { confirm: 'RESET' }),
  addTestData: () =>
    request<{ added: number; by_predicted_grade: Record<Grade, number> }>('POST', '/admin/demo/add'),
  activity: (offset: number) =>
    request<{ total: number; items: ActivityRow[] }>('GET', `/admin/activity?limit=50&offset=${offset}`),
};
