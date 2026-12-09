/**
 * Parses uploaded log files. Supported formats:
 *  1. JSON array or NDJSON: {timestamp, ip, username, eventType|event, status, country, resource}
 *  2. CSV with header: timestamp,ip,username,eventType,status,country,resource
 *  3. SSH auth.log style lines:
 *     "Nov 20 03:12:44 host sshd[123]: Failed password for root from 1.2.3.4 port 22 ssh2"
 *     "Nov 20 03:12:50 host sshd[123]: Accepted password for admin from 1.2.3.4 port 22 ssh2"
 */
const TYPES = ['LOGIN_SUCCESS', 'LOGIN_FAILURE', 'PASSWORD_RESET', 'PRIVILEGE_ESCALATION', 'FILE_ACCESS', 'PORT_SCAN', 'DATA_EXPORT', 'LOGOUT'];

function normalize(o) {
  const type = String(o.eventType || o.event || '').toUpperCase().replace(/[\s-]/g, '_');
  const eventType = TYPES.includes(type) ? type : (type.includes('FAIL') ? 'LOGIN_FAILURE' : type.includes('SUCC') ? 'LOGIN_SUCCESS' : null);
  const ts = new Date(o.timestamp || o.time || o.date);
  const ip = o.ip || o.src_ip || o.source;
  if (!eventType || isNaN(ts) || !ip) return null;
  return {
    timestamp: ts, ip: String(ip).trim(), username: o.username || o.user || 'unknown', eventType,
    status: o.status || (eventType === 'LOGIN_FAILURE' ? 'failure' : 'success'),
    country: o.country || 'Unknown', userAgent: o.userAgent || '', resource: o.resource || '', bytes: Number(o.bytes) || 0
  };
}

function parseCsv(text) {
  const [head, ...lines] = text.trim().split(/\r?\n/);
  const cols = head.split(',').map(c => c.trim());
  return lines.map(l => {
    const v = l.split(',');
    return Object.fromEntries(cols.map((c, i) => [c, (v[i] || '').trim()]));
  });
}

function parseSyslog(text) {
  const year = new Date().getFullYear();
  const re = /^(\w{3}\s+\d+\s[\d:]{8})\s+\S+\s+sshd\[\d+\]:\s+(Failed|Accepted)\s+\w+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+([\d.]+)/;
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(re);
    if (!m) continue;
    out.push({
      timestamp: new Date(`${m[1]} ${year} UTC`),
      ip: m[4], username: m[3],
      eventType: m[2] === 'Failed' ? 'LOGIN_FAILURE' : 'LOGIN_SUCCESS'
    });
  }
  return out;
}

function parseLogs(text, filename = '') {
  const t = text.trim();
  let raw = [];
  try {
    if (t.startsWith('[')) raw = JSON.parse(t);
    else if (t.startsWith('{')) raw = t.split(/\r?\n/).filter(Boolean).map(l => JSON.parse(l));
    else if (filename.endsWith('.csv') || /^timestamp\s*,/i.test(t)) raw = parseCsv(t);
    else raw = parseSyslog(t);
  } catch (e) { throw new Error('Could not parse file: ' + e.message); }
  return raw.map(normalize).filter(Boolean);
}

module.exports = { parseLogs, TYPES };
