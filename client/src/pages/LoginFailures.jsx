import React, { useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../api.js';
import { Card, Empty, PageHead, RangeSelect } from '../components/ui.jsx';

export default function LoginFailures() {
  const [days, setDays] = useState(30);
  const [d, setD] = useState(null);
  const [err, setErr] = useState('');
  useEffect(() => { api.get(`/analytics/login-failures?days=${days}`).then(setD).catch(e => setErr(e.message)); }, [days]);

  return (
    <>
      <PageHead title="Login Failure Analytics" desc="Where, when and against whom authentication is failing.">
        <RangeSelect value={days} onChange={setDays} />
      </PageHead>
      {err && <div className="error">{err}</div>}
      {d && (
        <>
          <div className="grid g2">
            <Card title="Failures per day">
              {d.byDay.length ? <ResponsiveContainer width="100%" height={260}>
                <LineChart data={d.byDay}><CartesianGrid strokeDasharray="3 3" stroke="#f0dfca" /><XAxis dataKey="day" tick={{ fontSize: 11 }} /><YAxis tick={{ fontSize: 11 }} /><Tooltip />
                  <Line type="monotone" dataKey="count" stroke="#f97316" strokeWidth={3} dot={false} name="Failures" /></LineChart>
              </ResponsiveContainer> : <Empty />}
            </Card>
            <Card title="Failures by country">
              {d.byCountry.length ? <ResponsiveContainer width="100%" height={260}>
                <BarChart data={d.byCountry} layout="vertical" margin={{ left: 20 }}><XAxis type="number" tick={{ fontSize: 11 }} /><YAxis type="category" dataKey="country" tick={{ fontSize: 11 }} width={90} /><Tooltip />
                  <Bar dataKey="count" fill="#fbbf24" radius={[0, 8, 8, 0]} name="Failures" /></BarChart>
              </ResponsiveContainer> : <Empty />}
            </Card>
          </div>
          <Card title="Failures by hour of day (UTC)" className="mb">
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={d.byHour}><CartesianGrid strokeDasharray="3 3" stroke="#f0dfca" /><XAxis dataKey="hour" tick={{ fontSize: 10 }} interval={1} /><YAxis tick={{ fontSize: 11 }} /><Tooltip />
                <Bar dataKey="count" fill="#f97316" radius={[6, 6, 0, 0]} name="Failures" /></BarChart>
            </ResponsiveContainer>
            <p style={{ color: 'var(--muted)', margin: '8px 0 0', fontSize: 12 }}>Spikes between 00:00 and 05:00 usually indicate automated attacks rather than users mistyping passwords.</p>
          </Card>
          <div className="grid g2e" style={{ marginTop: 18 }}>
            <Card title="Most targeted accounts">
              <table><thead><tr><th>Username</th><th>Failures</th><th>Source IPs</th></tr></thead>
                <tbody>{d.byUser.map(u => <tr key={u.username}><td><b>{u.username}</b></td><td>{u.count}</td><td>{u.uniqueIps}</td></tr>)}</tbody></table>
            </Card>
            <Card title="Top offending IPs">
              <table><thead><tr><th>IP</th><th>Country</th><th>Failures</th><th>Accounts</th></tr></thead>
                <tbody>{d.byIp.map(i => <tr key={i.ip}><td className="mono">{i.ip}</td><td>{i.country}</td><td>{i.count}</td><td>{i.uniqueUsers}</td></tr>)}</tbody></table>
            </Card>
          </div>
        </>
      )}
    </>
  );
}
