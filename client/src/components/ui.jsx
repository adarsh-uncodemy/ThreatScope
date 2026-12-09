import React from 'react';

export const Badge = ({ level, children }) => (
  <span className={`badge badge-${level}`}>{children || level}</span>
);

export const Kpi = ({ label, value, sub, tone }) => (
  <div className={`card kpi ${tone || ''}`}>
    <div className="kpi-label">{label}</div>
    <div className="kpi-value">{value}</div>
    {sub && <div className="kpi-sub">{sub}</div>}
  </div>
);

export const Card = ({ title, action, children, className = '' }) => (
  <div className={`card ${className}`}>
    {(title || action) && <div className="card-head"><h3>{title}</h3>{action}</div>}
    {children}
  </div>
);

export const Empty = ({ text = 'No data yet. Seed the database or upload a log file.' }) => <div className="empty">{text}</div>;

export const PageHead = ({ title, desc, children }) => (
  <div className="page-head">
    <div><h1>{title}</h1>{desc && <p>{desc}</p>}</div>
    <div className="page-actions">{children}</div>
  </div>
);

export const RangeSelect = ({ value, onChange }) => (
  <select className="input" value={value} onChange={e => onChange(Number(e.target.value))}>
    <option value={1}>Last 24 hours</option>
    <option value={7}>Last 7 days</option>
    <option value={30}>Last 30 days</option>
    <option value={90}>Last 90 days</option>
  </select>
);

export const ScoreBar = ({ score, level }) => (
  <div className="scorebar"><div className={`scorefill fill-${level}`} style={{ width: `${score}%` }} /><span>{score}</span></div>
);
