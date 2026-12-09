import React, { useCallback, useEffect, useState } from 'react';
import { api, fmt, RULE_LABELS } from '../api.js';
import { Badge, Card, Empty, PageHead, ScoreBar } from '../components/ui.jsx';

export default function IpThreats() {
  const [rows, setRows] = useState([]);
  const [sel, setSel] = useState(null);
  const [detail, setDetail] = useState(null);
  const [err, setErr] = useState('');
  const load = useCallback(() => api.get('/analytics/ip-threats?limit=100').then(setRows).catch(e => setErr(e.message)), []);
  useEffect(() => { load(); }, [load]);

  const open = async (ip) => { setSel(ip); setDetail(await api.get(`/analytics/ip/${ip}`)); };
  const block = async (ip) => { await api.post('/alerts/blocklist', { ip, reason: 'Blocked from IP Threat Monitor' }); load(); };
  const unblock = async (ip) => { await api.del(`/alerts/blocklist/${ip}`); load(); };

  return (
    <>
      <PageHead title="IP Threat Monitoring" desc="Every source IP is scored 0–100 from failures, scans, accounts targeted and alert severity." />
      {err && <div className="error">{err}</div>}
      <Card>
        {rows.length ? (
          <div className="table-wrap"><table>
            <thead><tr><th>IP address</th><th>Country</th><th>Threat score</th><th>Level</th><th>Failures</th><th>Scans</th><th>Accounts</th><th>Alerts</th><th>Last seen</th><th></th></tr></thead>
            <tbody>{rows.map(r => (
              <tr key={r.ip}>
                <td><button className="link mono" onClick={() => open(r.ip)}>{r.ip}</button></td>
                <td>{r.country}</td><td><ScoreBar score={r.score} level={r.level} /></td>
                <td><Badge level={r.level} /> {r.blocked && <Badge level="blocked">blocked</Badge>}</td>
                <td>{r.failures}</td><td>{r.scans}</td><td>{r.uniqueUsers}</td><td>{r.alerts}</td><td>{fmt(r.lastSeen)}</td>
                <td>{r.blocked
                  ? <button className="btn ghost sm" onClick={() => unblock(r.ip)}>Unblock</button>
                  : <button className="btn danger sm" onClick={() => block(r.ip)}>Block</button>}</td>
              </tr>))}</tbody>
          </table></div>
        ) : <Empty />}
      </Card>

      {sel && (
        <div className="drawer-bg" onClick={() => { setSel(null); setDetail(null); }}>
          <div className="drawer" onClick={e => e.stopPropagation()}>
            <div className="card-head"><h2 className="mono" style={{ margin: 0 }}>{sel}</h2><button className="btn ghost sm" onClick={() => { setSel(null); setDetail(null); }}>Close</button></div>
            {!detail ? <p>Loading…</p> : (
              <>
                <Card title="Activity summary">{detail.summary.map(s => <div key={s.type} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0' }}><span>{s.type}</span><b>{s.count}</b></div>)}</Card>
                <Card title={`Alerts (${detail.alerts.length})`} className="mt">
                  {detail.alerts.length ? detail.alerts.map(a => <div key={a._id} style={{ padding: '6px 0' }}><Badge level={a.severity} /> <b>{RULE_LABELS[a.rule]}</b><div style={{ color: 'var(--muted)', fontSize: 12 }}>{a.description}</div></div>) : <Empty text="No alerts for this IP." />}
                </Card>
                <Card title="Recent events" className="mt">
                  <table><tbody>{detail.events.slice(0, 25).map(e => <tr key={e._id}><td style={{ fontSize: 12 }}>{fmt(e.timestamp)}</td><td>{e.eventType}</td><td>{e.username}</td></tr>)}</tbody></table>
                </Card>
              </>
            )}
          </div>
        </div>
      )}
    </>
  );
}
