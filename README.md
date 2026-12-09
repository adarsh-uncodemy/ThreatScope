# ThreatScope – Cybersecurity Analytics Dashboard

Analyze security logs and identify suspicious activity. Built on the **MERN** stack (MongoDB, Express, React, Node).

## Features
| Module | What it does |
|---|---|
| **Login failure analytics** | Failures per day / hour / country, most-targeted accounts, top offending IPs |
| **IP threat monitoring** | 0–100 threat score per IP, drill-down drawer, one-click block / unblock |
| **Suspicious activity detection** | 6 rules: brute force, password spraying, account takeover (success after failures), port scan, impossible travel, off-hours privileged activity |
| **Security incident reports** | Escalate alerts → incident, status workflow, notes, MTTR, print/PDF and CSV export |
| **Log explorer** | Search/filter events; upload JSON, NDJSON, CSV or sshd `auth.log`; REST ingest endpoint |

## Quick start (no Docker)
Prerequisites: Node 18+, MongoDB running locally (`mongodb://127.0.0.1:27017`).

```bash
npm run install:all      # installs root, server and client deps
npm run seed             # loads 30 days of demo logs + attack scenarios, runs detection
npm run dev              # API on :5000, React on http://localhost:5173
```

Production-style: `npm run build && npm start` → everything served from http://localhost:5000.

Config lives in `server/.env` (Mongo URI and detection thresholds).

## Project layout
```
server/  models/ (LogEvent, Alert, Incident, BlockedIP)  routes/  services/detector.js  services/threatScore.js  utils/parser.js  seed.js
client/  src/pages/ (Dashboard, LoginFailures, IpThreats, Suspicious, Incidents, IncidentDetail, Logs)
sample-logs/  sample.csv, auth.log  – try these in Log Explorer → Upload
```

## API
- `GET /api/analytics/overview|timeline|login-failures|event-types|ip-threats?days=30`, `GET /api/analytics/ip/:ip`
- `GET /api/logs`, `POST /api/logs/upload` (multipart `file`), `POST /api/logs/ingest` (JSON event or array), `DELETE /api/logs`
- `GET /api/alerts`, `POST /api/alerts/scan`, `POST /api/alerts/escalate {alertIds}`, blocklist under `/api/alerts/blocklist`
- `GET/POST /api/incidents`, `PATCH /api/incidents/:id`, `POST /api/incidents/:id/notes`, `GET /api/incidents/:id/report[?format=csv]`

Ingest example:
```bash
curl -X POST localhost:5000/api/logs/ingest -H "Content-Type: application/json" \
  -d '{"timestamp":"2026-11-23T02:00:00Z","ip":"45.9.9.9","username":"root","eventType":"LOGIN_FAILURE","country":"Russia"}'
```

## Tuning detection
`BRUTE_FORCE_THRESHOLD` (default 5 failures), `BRUTE_FORCE_WINDOW_MIN` (10), `SPRAY_USER_THRESHOLD` (5 accounts) in `server/.env`. Alerts are de-duplicated by fingerprint, so re-scanning is safe.
