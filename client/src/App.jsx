import React from 'react';
import { NavLink, Route, Routes } from 'react-router-dom';
import Dashboard from './pages/Dashboard.jsx';
import LoginFailures from './pages/LoginFailures.jsx';
import IpThreats from './pages/IpThreats.jsx';
import Suspicious from './pages/Suspicious.jsx';
import Incidents from './pages/Incidents.jsx';
import IncidentDetail from './pages/IncidentDetail.jsx';
import Logs from './pages/Logs.jsx';

const NAV = [
  ['/', 'Overview', '◎'],
  ['/login-failures', 'Login Failures', '⚠'],
  ['/ip-threats', 'IP Threats', '⌖'],
  ['/suspicious', 'Suspicious Activity', '⚑'],
  ['/incidents', 'Incident Reports', '▤'],
  ['/logs', 'Log Explorer', '≡']
];

export default function App() {
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><span className="logo">T</span><div><b>ThreatScope</b><small>Security Analytics</small></div></div>
        <nav>
          {NAV.map(([to, label, icon]) => (
            <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => 'nav-link' + (isActive ? ' active' : '')}>
              <span className="nav-ico">{icon}</span>{label}
            </NavLink>
          ))}
        </nav>
        <div className="side-foot">Detection rules: brute force, spraying, takeover, port scan, impossible travel, off-hours.</div>
      </aside>
      <main className="main">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/login-failures" element={<LoginFailures />} />
          <Route path="/ip-threats" element={<IpThreats />} />
          <Route path="/suspicious" element={<Suspicious />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/incidents/:id" element={<IncidentDetail />} />
          <Route path="/logs" element={<Logs />} />
        </Routes>
      </main>
    </div>
  );
}
