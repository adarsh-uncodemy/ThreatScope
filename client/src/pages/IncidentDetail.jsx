import React, { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { api, fmt, RULE_LABELS } from '../api.js';
import { Badge, Card, Empty, PageHead } from '../components/ui.jsx';

export default function IncidentDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const [inc, setInc] = useState(null);
  const [note, setNote] = useState('');
  const [events, setEvents] = useState([]);
  const load = () => api.get(`/incidents/${id}/report`).then(r => { setInc(r.incident); setEvents(r.relatedEvents); });
  useEffect(() => { load(); }, [id]);

  const patch = async (p) => { await api.patch(`/incidents/${id}`, p); load(); };
  const addNote = async () => { if (!note.trim()) return; await api.post(`/incidents/${id}/notes`, { text: note }); setNote(''); load(); };
  const remove = async () => { if (confirm('Delete this incident? Linked alerts will be released.')) { await api.del(`/incidents/${id}`); nav('/incidents'); } };

  if (!inc) return <p>Loading…</p>;
  return (
    <>
      <PageHead title={`${inc.ref} — ${inc.title}`} desc={`Opened ${fmt(inc.createdAt)}${inc.resolvedAt ? ` · closed ${fmt(inc.resolvedAt)}` : ''}`}>
        <button className="btn ghost" onClick={() => window.print()}>Print / Save PDF</button>
        <a className="btn ghost" style={{ textDecoration: 'none' }} href={`/api/incidents/${id}/report?format=csv`}>Export CSV</a>
        <button className="btn danger" onClick={remove}>Delete</button>
      </PageHead>
      <div className="detail-grid">
        <div>
          <Card title="Summary"><div className="pre">{inc.summary || 'No summary provided.'}</div></Card>
          <Card title={`Linked alerts (${inc.alerts.length})`} className="mt">
            {inc.alerts.length ? inc.alerts.map(a => (
              <div key={a._id} style={{ padding: '8px 0', borderBottom: '1px solid #f7ecdc' }}>
                <Badge level={a.severity} /> <b>{a.title}</b>
                <div style={{ color: 'var(--muted)', fontSize: 12 }}>{RULE_LABELS[a.rule]} · {a.description}</div>
              </div>)) : <Empty text="No alerts linked." />}
          </Card>
          <Card title="Related log events" className="mt">
            <div className="table-wrap"><table>
              <thead><tr><th>Time</th><th>IP</th><th>User</th><th>Event</th></tr></thead>
              <tbody>{events.slice(0, 20).map(e => <tr key={e._id}><td>{fmt(e.timestamp)}</td><td className="mono">{e.ip}</td><td>{e.username}</td><td>{e.eventType}</td></tr>)}</tbody>
            </table></div>
          </Card>
          <Card title="Investigation notes" className="mt">
            <div className="notes">{inc.notes.map((n, i) => <div className="note" key={i}>{n.text}<br /><small>{n.author} · {fmt(n.at)}</small></div>)}
              {!inc.notes.length && <Empty text="No notes yet." />}</div>
            <div className="no-print"><textarea className="input" placeholder="Add a note…" value={note} onChange={e => setNote(e.target.value)} />
              <button className="btn mt" onClick={addNote}>Add note</button></div>
          </Card>
        </div>
        <Card title="Details" className="meta">
          <div><span>Status</span>
            <select className="input" value={inc.status} onChange={e => patch({ status: e.target.value })}>
              {['open', 'investigating', 'contained', 'resolved', 'false_positive'].map(s => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}</select></div>
          <div><span>Severity</span>
            <select className="input" value={inc.severity} onChange={e => patch({ severity: e.target.value })}>{['low', 'medium', 'high', 'critical'].map(s => <option key={s}>{s}</option>)}</select></div>
          <div><span>Assignee</span><input className="input" defaultValue={inc.assignee} onBlur={e => e.target.value !== inc.assignee && patch({ assignee: e.target.value })} /></div>
          <div><span>IPs</span><b className="mono" style={{ textAlign: 'right' }}>{inc.ips.join(', ') || '—'}</b></div>
          <div><span>Accounts</span><b>{inc.usernames.join(', ') || '—'}</b></div>
        </Card>
      </div>
    </>
  );
}
