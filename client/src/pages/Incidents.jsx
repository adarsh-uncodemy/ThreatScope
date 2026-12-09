import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api, fmt } from '../api.js';
import { Badge, Card, Empty, Kpi, PageHead } from '../components/ui.jsx';

export default function Incidents() {
  const nav = useNavigate();
  const [items, setItems] = useState([]);
  const [stats, setStats] = useState(null);
  const [status, setStatus] = useState('');
  const [form, setForm] = useState(null);
  const load = () => Promise.all([api.get('/incidents' + (status ? `?status=${status}` : '')), api.get('/incidents/stats')]).then(([a, b]) => { setItems(a); setStats(b); });
  useEffect(() => { load(); }, [status]);

  const create = async () => {
    const inc = await api.post('/incidents', form);
    setForm(null); nav(`/incidents/${inc._id}`);
  };

  return (
    <>
      <PageHead title="Security Incident Reports" desc="Track investigations from detection to resolution and export reports.">
        <select className="input" value={status} onChange={e => setStatus(e.target.value)}>
          <option value="">All statuses</option>{['open', 'investigating', 'contained', 'resolved', 'false_positive'].map(s => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}</select>
        <button className="btn" onClick={() => setForm({ title: '', severity: 'medium', summary: '', assignee: '' })}>+ New incident</button>
      </PageHead>
      {stats && (
        <div className="grid g3">
          <Kpi label="Total incidents" value={stats.byStatus.reduce((s, x) => s + x.count, 0)} />
          <Kpi label="Mean time to resolve" value={`${stats.mttrHours}h`} sub="resolved incidents" />
          <Card title="By severity">
            <ResponsiveContainer width="100%" height={70}>
              <BarChart data={stats.bySeverity}><XAxis dataKey="severity" tick={{ fontSize: 11 }} /><YAxis hide /><Tooltip /><Bar dataKey="count" fill="#f97316" radius={[6, 6, 0, 0]} /></BarChart>
            </ResponsiveContainer>
          </Card>
        </div>
      )}
      {form && (
        <Card title="New incident" className="mb">
          <div className="filters">
            <input className="input" style={{ flex: 2 }} placeholder="Title" value={form.title} onChange={e => setForm({ ...form, title: e.target.value })} />
            <select className="input" value={form.severity} onChange={e => setForm({ ...form, severity: e.target.value })}>{['low', 'medium', 'high', 'critical'].map(s => <option key={s}>{s}</option>)}</select>
            <input className="input" placeholder="Assignee" value={form.assignee} onChange={e => setForm({ ...form, assignee: e.target.value })} />
          </div>
          <textarea className="input" placeholder="Summary" value={form.summary} onChange={e => setForm({ ...form, summary: e.target.value })} />
          <div style={{ marginTop: 10, display: 'flex', gap: 8 }}>
            <button className="btn" disabled={!form.title} onClick={create}>Create</button><button className="btn ghost" onClick={() => setForm(null)}>Cancel</button></div>
        </Card>
      )}
      <Card>
        {items.length ? (
          <div className="table-wrap"><table>
            <thead><tr><th>Ref</th><th>Title</th><th>Severity</th><th>Status</th><th>Assignee</th><th>IPs</th><th>Created</th></tr></thead>
            <tbody>{items.map(i => (
              <tr key={i._id} style={{ cursor: 'pointer' }} onClick={() => nav(`/incidents/${i._id}`)}>
                <td className="mono"><b>{i.ref}</b></td><td>{i.title}</td><td><Badge level={i.severity} /></td>
                <td><Badge level={i.status}>{i.status.replace('_', ' ')}</Badge></td><td>{i.assignee}</td>
                <td className="mono">{i.ips.slice(0, 2).join(', ')}{i.ips.length > 2 ? ` +${i.ips.length - 2}` : ''}</td><td>{fmt(i.createdAt)}</td>
              </tr>))}</tbody>
          </table></div>
        ) : <Empty text="No incidents yet. Escalate alerts from Suspicious Activity or create one manually." />}
      </Card>
    </>
  );
}
