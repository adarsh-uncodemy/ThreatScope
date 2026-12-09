async function request(path, options = {}) {
  const res = await fetch('/api' + path, {
    headers: options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' },
    ...options,
    body: options.body && !(options.body instanceof FormData) ? JSON.stringify(options.body) : options.body
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || 'Request failed');
  return data;
}

export const api = {
  get: (p) => request(p),
  post: (p, body) => request(p, { method: 'POST', body }),
  patch: (p, body) => request(p, { method: 'PATCH', body }),
  del: (p) => request(p, { method: 'DELETE' }),
  upload: (p, formData) => request(p, { method: 'POST', body: formData })
};

export const fmt = (d) => d ? new Date(d).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';
export const RULE_LABELS = {
  BRUTE_FORCE: 'Brute force', PASSWORD_SPRAY: 'Password spraying', SUCCESS_AFTER_FAILURES: 'Account takeover',
  OFF_HOURS_ACTIVITY: 'Off-hours activity', PORT_SCAN: 'Port scan', IMPOSSIBLE_TRAVEL: 'Impossible travel'
};
