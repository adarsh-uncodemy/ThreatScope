import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api, fmt, RULE_LABELS } from '../api.js';
import { Badge, Card, Empty, PageHead } from '../components/ui.jsx';

const SEV_COLORS = { critical: '#ef4444', high: '#f97316', medium: '#fbbf24', low: '#86efac' };

export default function Suspicious() {
  const nav = useNavigate();
  const [alerts, setAlerts] = useState([]);
  const [sum, setSum] = useState(null);
  const [filters, setFilters] = useState({ severity: '', rule: '', unassigned: 'false' });
  const [selected, setSelected] = useState([]);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');

  const load = useCallback(async () => {
    const qs = new URLSearchParams(Object.entries(filters).filter(([, v]) => v)).toString();
    const [a, s] = await Promise.all([api.get('/alerts?' + qs), api.get('/alerts/summary')]);
    setAlerts(a); setSum(s); setSelected([]);
  }, [filters]);
  useEffect(() => { load().catch(e => setMsg(e.message)); }, [load]);

  const scan = async () => {
    setBusy(true);
    try { const r = await api.post('/alerts/scan'); setMsg(`Scan complete – ${r.created} new alert(s).`); await load(); }
    catch (e) { setMsg(e.message); } finally { setBusy(false); setTimeout(() => setMsg(''), 4000); }
  };
  const escalate = async () => {
    const inc = await api.post('/alerts/escalate', { alertIds: selected });
    nav(`/incidents/${inc._id}`);
  };
  const toggle = id => setSelected(s => s.includes(id) ? s.filter(x => x !== id) : [...s, id]);

  return (
    <>
      <PageHead title="Suspicious Activity Detection" desc="Rule-based detections run against ingested logs. Select alerts to escalate them into an incident.">
        <button className="btn ghost" disabled={!selected.length} onClick={escalate}>Escalate {selected.length || ''} to incident</button>
        <button className="btn" onClick={scan} disabled={busy}>{busy ? 'Scanning…' : 'Run detection scan'}</button>
      </PageHead>
      {sum && (
        <div className="grid g2e">
          <Card title="Alerts by severity">
            <ResponsiveContainer width="100%" height={200}>
              <PieChart><Pie data={sum.bySeverity} dataKey="count" nameKey="severity" outerRadius={80} label={e => e.severity}>
                {sum.bySeverity.map(s => <Cell key={s.severity} fill={SEV_COLORS[s.severity]} />)}</Pie><Tooltip /></PieChart>
            </ResponsiveContainer>
          </Card>
          <Card title="Alerts by rule">
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={sum.byRule.map(r => ({ ...r, rule: RULE_LABELS[r.rule] }))} layout="vertical" margin={{ left: 40 }}>
                <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} /><YAxis type="category" dataKey="rule" width={130} tick={{ fontSize: 11 }} /><Tooltip />
                <Bar dataKey="count" fill="#f97316" radius={[0, 8, 8, 0]} /></BarChart>
            </ResponsiveContainer>
          </Card>
        </div>
      )}
      <Card>
        <div className="filters">
          <select className="input" value={filters.severity} onChange={e => setFilters({ ...filters, severity: e.target.value })}>
            <option value="">All severities</option>{['critical', 'high', 'medium', 'low'].map(s => <option key={s}>{s}</option>)}</select>
          <select className="input" value={filters.rule} onChange={e => setFilters({ ...filters, rule: e.target.value })}>
            <option value="">All rules</option>{Object.entries(RULE_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
          <select className="input" value={filters.unassigned} onChange={e => setFilters({ ...filters, unassigned: e.target.value })}>
            <option value="false">All alerts</option><option value="true">Not in an incident</option></select>
        </div>
        {alerts.length ? (
          <div className="table-wrap"><table>
            <thead><tr><th></th><th>Severity</th><th>Detection</th><th>Source</th><th>Events</th><th>Last seen</th><th>Incident</th></tr></thead>
            <tbody>{alerts.map(a => (
              <tr key={a._id}>
                <td><input type="checkbox" disabled={!!a.incident} checked={selected.includes(a._id)} onChange={() => toggle(a._id)} /></td>
                <td><Badge level={a.severity} /></td>
                <td><b>{a.title}</b><div style={{ color: 'var(--muted)', fontSize: 12 }}>{RULE_LABELS[a.rule]} — {a.description}</div></td>
                <td className="mono">{a.ip}{a.username ? ` / ${a.username}` : ''}</td><td>{a.eventCount}</td><td>{fmt(a.lastSeen)}</td>
                <td>{a.incident ? <button className="link" onClick={() => nav(`/incidents/${a.incident}`)}>View</button> : '—'}</td>
              </tr>))}</tbody>
          </table></div>
        ) : <Empty text="No alerts match. Seed data or run a detection scan." />}
      </Card>
      {msg && <div className="toast">{msg}</div>}
    </>
  );
}
