import React, { useCallback, useEffect, useRef, useState } from 'react';
import { api, fmt } from '../api.js';
import { Badge, Card, Empty, PageHead } from '../components/ui.jsx';

const TYPES = ['LOGIN_SUCCESS', 'LOGIN_FAILURE', 'PASSWORD_RESET', 'PRIVILEGE_ESCALATION', 'FILE_ACCESS', 'PORT_SCAN', 'DATA_EXPORT', 'LOGOUT'];

export default function Logs() {
  const [data, setData] = useState({ items: [], total: 0, page: 1, pages: 1 });
  const [f, setF] = useState({ type: '', ip: '', user: '', page: 1 });
  const [msg, setMsg] = useState('');
  const [uploading, setUploading] = useState(false);
  const fileRef = useRef();

  const load = useCallback(() => {
    const qs = new URLSearchParams(Object.entries(f).filter(([, v]) => v)).toString();
    api.get('/logs?' + qs).then(setData).catch(e => setMsg(e.message));
  }, [f]);
  useEffect(() => { load(); }, [load]);

  const upload = async (file) => {
    if (!file) return;
    setUploading(true); setMsg('');
    try {
      const fd = new FormData(); fd.append('file', file);
      const r = await api.upload('/logs/upload', fd);
      setMsg(`Imported ${r.imported} events · ${r.detection.created} new alert(s) raised.`);
      setF({ ...f, page: 1 }); load();
    } catch (e) { setMsg(e.message); } finally { setUploading(false); fileRef.current.value = ''; }
  };

  return (
    <>
      <PageHead title="Log Explorer" desc="Search raw security events and import new logs for analysis." />
      <div className="drop mb">
        <b>Upload security logs</b>
        <p style={{ margin: '6px 0 12px', color: 'var(--muted)' }}>Supports JSON / NDJSON, CSV (timestamp,ip,username,eventType,status,country,resource) and sshd <code>auth.log</code>. Detection runs automatically after import.</p>
        <input ref={fileRef} type="file" accept=".json,.csv,.log,.txt,.ndjson" onChange={e => upload(e.target.files[0])} disabled={uploading} />
        {msg && <p style={{ marginBottom: 0, fontWeight: 600 }}>{msg}</p>}
      </div>
      <Card>
        <div className="filters">
          <select className="input" value={f.type} onChange={e => setF({ ...f, type: e.target.value, page: 1 })}><option value="">All event types</option>{TYPES.map(t => <option key={t}>{t}</option>)}</select>
          <input className="input" placeholder="IP prefix e.g. 185.220" value={f.ip} onChange={e => setF({ ...f, ip: e.target.value, page: 1 })} />
          <input className="input" placeholder="Username" value={f.user} onChange={e => setF({ ...f, user: e.target.value, page: 1 })} />
        </div>
        {data.items.length ? (
          <div className="table-wrap"><table>
            <thead><tr><th>Time</th><th>IP</th><th>Country</th><th>User</th><th>Event</th><th>Resource</th></tr></thead>
            <tbody>{data.items.map(e => (
              <tr key={e._id}><td>{fmt(e.timestamp)}</td><td className="mono">{e.ip}</td><td>{e.country}</td><td>{e.username}</td>
                <td><Badge level={e.status === 'failure' ? 'high' : e.eventType === 'LOGIN_SUCCESS' ? 'low' : 'medium'}>{e.eventType}</Badge></td><td className="mono">{e.resource}</td></tr>))}</tbody>
          </table></div>
        ) : <Empty />}
        <div className="pager">
          <span>{data.total.toLocaleString()} events</span>
          <span><button className="btn ghost sm" disabled={f.page <= 1} onClick={() => setF({ ...f, page: f.page - 1 })}>Prev</button>
            {' '}Page {data.page} / {data.pages || 1}{' '}
            <button className="btn ghost sm" disabled={f.page >= data.pages} onClick={() => setF({ ...f, page: f.page + 1 })}>Next</button></span>
        </div>
      </Card>
    </>
  );
}
