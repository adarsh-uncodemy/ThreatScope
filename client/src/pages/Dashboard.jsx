import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis, Legend } from 'recharts';
import { api, fmt, RULE_LABELS } from '../api.js';
import { Badge, Card, Empty, Kpi, PageHead, RangeSelect } from '../components/ui.jsx';

const COLORS = ['#f97316', '#fbbf24', '#2b1d12', '#dc2626', '#16a34a', '#2563eb', '#a855f7', '#8a7664'];

export default function Dashboard() {
  const [days, setDays] = useState(30);
  const [o, setO] = useState(null);
  const [timeline, setTimeline] = useState([]);
  const [types, setTypes] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [threats, setThreats] = useState([]);
  const [err, setErr] = useState('');

  useEffect(() => {
    setErr('');
    Promise.all([
      api.get(`/analytics/overview?days=${days}`), api.get(`/analytics/timeline?days=${days}`),
      api.get(`/analytics/event-types?days=${days}`), api.get('/alerts'), api.get('/analytics/ip-threats?limit=5')
    ]).then(([a, b, c, d, e]) => { setO(a); setTimeline(b); setTypes(c); setAlerts(d.slice(0, 6)); setThreats(e); })
      .catch(e => setErr(e.message));
  }, [days]);

  return (
    <>
      <PageHead title="Security Overview" desc="Real-time picture of authentication activity, threats and open incidents.">
        <RangeSelect value={days} onChange={setDays} />
      </PageHead>
      {err && <div className="error">{err} — is the API running and MongoDB connected?</div>}
      {o && (
        <div className="grid g4">
          <Kpi label="Total events" value={o.events.toLocaleString()} sub={`${o.uniqueIps} unique IPs`} />
          <Kpi label="Failed logins" value={o.failures.toLocaleString()} sub={`${o.failureRate}% failure rate`} tone="warn" />
          <Kpi label="Active alerts" value={o.openAlerts} sub={`${o.criticalAlerts} critical overall`} tone="danger" />
          <Kpi label="Open incidents" value={o.openIncidents} sub="open + investigating" />
        </div>
      )}
      <div className="grid g2">
        <Card title="Authentication activity">
          {timeline.length ? (
            <ResponsiveContainer width="100%" height={280}>
              <AreaChart data={timeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="#f0dfca" />
                <XAxis dataKey="label" tick={{ fontSize: 11 }} /><YAxis tick={{ fontSize: 11 }} /><Tooltip /><Legend />
                <Area type="monotone" dataKey="successes" stackId="1" stroke="#16a34a" fill="#bbf7d0" name="Successful" />
                <Area type="monotone" dataKey="failures" stackId="1" stroke="#f97316" fill="#fed7aa" name="Failed" />
                <Area type="monotone" dataKey="other" stackId="1" stroke="#8a7664" fill="#e7dccd" name="Other events" />
              </AreaChart>
            </ResponsiveContainer>
          ) : <Empty />}
        </Card>
        <Card title="Event types">
          {types.length ? (
            <ResponsiveContainer width="100%" height={280}>
              <PieChart>
                <Pie data={types} dataKey="count" nameKey="type" innerRadius={55} outerRadius={95} paddingAngle={2}>
                  {types.map((_, i) => <Cell key={i} fill={COLORS[i % COLORS.length]} />)}
                </Pie>
                <Tooltip /><Legend wrapperStyle={{ fontSize: 11 }} />
              </PieChart>
            </ResponsiveContainer>
          ) : <Empty />}
        </Card>
      </div>
      <div className="grid g2e">
        <Card title="Latest alerts" action={<Link className="link" to="/suspicious">View all →</Link>}>
          {alerts.length ? (
            <div className="table-wrap"><table><tbody>
              {alerts.map(a => (
                <tr key={a._id}>
                  <td><Badge level={a.severity} /></td>
                  <td><b>{a.title}</b><div style={{ color: 'var(--muted)', fontSize: 12 }}>{RULE_LABELS[a.rule]} · {fmt(a.lastSeen)}</div></td>
                </tr>
              ))}
            </tbody></table></div>
          ) : <Empty text="No alerts. Run a scan." />}
        </Card>
        <Card title="Top threat IPs" action={<Link className="link" to="/ip-threats">View all →</Link>}>
          {threats.length ? (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={threats} layout="vertical" margin={{ left: 30 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#f0dfca" horizontal={false} />
                <XAxis type="number" domain={[0, 100]} tick={{ fontSize: 11 }} /><YAxis type="category" dataKey="ip" tick={{ fontSize: 11 }} width={110} /><Tooltip />
                <Bar dataKey="score" name="Threat score" radius={[0, 8, 8, 0]} fill="#f97316" />
              </BarChart>
            </ResponsiveContainer>
          ) : <Empty />}
        </Card>
      </div>
    </>
  );
}
