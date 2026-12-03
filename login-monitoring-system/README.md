# LoginGuard: Login Attempt Monitoring System

A Flask + SQLite web app that records every login attempt, detects suspicious behaviour
(brute force, credential stuffing, guessed passwords), locks accounts automatically and
shows everything on a dark security dashboard. Built as a college cybersecurity project.

> Use it only on localhost or a test environment you control. It never blocks or tracks
> IP addresses outside requests made to this app.

## 1. Architecture

```
Browser (HTML/CSS/JS + Chart.js)
   |  forms (POST + CSRF token)   |  fetch() JSON every 15 s
   v                              v
Routes (Flask Blueprints): auth, dashboard, history, alerts, ips, accounts, settings
   |
Services:  auth_service --> monitor_service --> detection_service
           (login, lockout)  (records attempts,    (rules -> alerts,
                              queries for the UI)   flags attempts)
   |
SQLite (instance/monitor.db): users, login_attempts, security_alerts, lockout_events, settings
```

Login flow: CSRF check -> rate limit -> `attempt_login()` (is the account locked? check password
hash) -> record attempt (IP from `request.remote_addr`) -> on failure count and maybe lock ->
`analyze_attempt()` runs the detection rules -> dashboard reads the results.

## 2. Folder structure

```
login-monitoring-system/
├── run.py                  start the app
├── config.py               settings, default thresholds, secure cookie config
├── requirements.txt  pytest.ini  .gitignore  README.md
├── app/
│   ├── __init__.py         application factory, error handlers, `seed-demo` command
│   ├── extensions.py       LoginManager, CSRFProtect, Limiter
│   ├── database.py         SQLite connection + schema
│   ├── models.py           User class, settings helpers
│   ├── services/           auth_service.py  monitor_service.py  detection_service.py
│   ├── routes/             auth  dashboard  history  alerts  ips  accounts  settings
│   ├── utils/              validators.py  security.py  timeutil.py  seed_data.py
│   ├── templates/          base, auth_base, _macros, dashboard, history, alerts, ...
│   └── static/             css/main.css  js/main.js  js/dashboard.js  js/vendor/chart.umd.js
└── tests/                  test_auth.py  test_detection.py  (22 tests)
```

## 3. Database

| Table | Columns |
|---|---|
| users | id, username, email, password_hash, role, failed_attempts, locked_until, created_at |
| login_attempts | id, username, ip_address, timestamp, status, failure_reason, is_suspicious |
| security_alerts | id, alert_type, description, ip_address, username, timestamp, severity, status |
| lockout_events | id, username, ip_address, event_type (lock/unlock), timestamp, details |
| settings | key, value (the configurable thresholds) |

All timestamps are UTC text (`YYYY-MM-DD HH:MM:SS`).

## 4. Run it in VS Code

1. Install Python 3.10+ and open the project folder in VS Code (`File > Open Folder`).
2. Open a terminal (`Ctrl+` `` ` ``) and create a virtual environment:
   - Windows: `python -m venv venv` then `venv\Scripts\activate`
   - macOS/Linux: `python3 -m venv venv` then `source venv/bin/activate`
3. Install dependencies: `pip install -r requirements.txt`
4. Load demo data (optional but recommended): `flask --app run seed-demo`
   Creates `admin / Admin@12345` and `alice, bob, carol, dave / Password@123` (dave starts locked).
5. Start the server: `python run.py` and open http://127.0.0.1:5000
6. If you skip step 4, click **Create one** on the login page. The first account becomes admin.
7. Run the tests: `pytest`

## 5. Detection rules (all thresholds editable on the Settings page)

| Rule | Default | Severity |
|---|---|---|
| Brute force: failed logins from one IP | 5 in 120 s | High |
| Repeated attacks on one username | 5 in 300 s | Medium |
| Multiple usernames tried from one IP | 3 in 300 s | Critical |
| Success after recent failures (possible guessed password) | 3 failures in 300 s | Critical |
| Login from a new IP for a user who normally uses another | n/a | Low |
| Account locked | 5 consecutive failures, 15 min | High |

Matching attempts get `is_suspicious = 1` (shown in Login History). The same alert is not
repeated inside its time window, which keeps the alert list readable.

## 6. How to test every feature

| Feature | How |
|---|---|
| Registration + validation | Go to `/register`. Try a weak password, a bad email, mismatched passwords: each shows an error. Register a valid user. |
| Password hashing | Open `instance/monitor.db` (VS Code SQLite extension). `password_hash` looks like `scrypt:...`, never the password. |
| Login / logout | Sign in, then use **Sign out** in the sidebar. Visit `/dashboard` while signed out: you are sent to the login page. |
| Attempt logging | After any login, open **Login History**: username, IP, time, status and reason are listed. |
| Same response for wrong user and wrong password | Try `nobody` and `alice` with wrong passwords: the message is identical (prevents username discovery). |
| Account lockout | Enter a wrong password 5 times for one user. You see the lock message. The correct password is now also refused. See **Account Management** (status Locked, lockout log). |
| Auto-unlock | In Settings set lockout duration to 1 minute, lock an account, wait, then sign in with the right password. The lockout log shows an automatic unlock. |
| Manual unlock | As admin open **Account Management** and click **Unlock** on a locked user. |
| Brute-force / multi-username alerts | Fail 3 logins with 3 different usernames: a critical alert appears. Fail 5 times quickly: a high alert appears. See **Security Alerts**. |
| Dashboard | Cards, 3 charts, threat level, recent activity and latest alerts refresh every 15 s. |
| Login History filters | Search text, status, suspicious only, date range, pagination, **Export CSV**. |
| Alerts | Filter by severity and status. As admin change a status to acknowledged or resolved. |
| Suspicious IPs | Shows each IP with failures, usernames tried, flagged attempts, alert count and risk. |
| Settings | As admin change a threshold (for example IP failures from 5 to 2), save, and repeat the attack to see the new rule apply. Invalid numbers are rejected. |
| Permissions | Sign in as a normal user: Settings are read-only, no Unlock or status buttons. Posting directly returns 403. |
| Rate limiting | Send more than 20 login POSTs in a minute: you get a 429 page. |

**Testing from different IP addresses.** On localhost every request comes from 127.0.0.1, and the
app deliberately ignores `X-Forwarded-For`. The automated tests set `REMOTE_ADDR` to simulate other
IPs, and `seed-demo` creates attempts from fake documentation-range IPs.

## 7. Security concepts and where they are in the code

| Concept | Where | Why |
|---|---|---|
| Password hashing (salted scrypt) | `auth_service.register_user` | A stolen database does not reveal passwords. |
| SQL injection protection | every query uses `?` placeholders | Input is data, never SQL. |
| CSRF protection | `CSRFProtect` + hidden token in every form; logout is POST | Other sites cannot make your browser submit actions. |
| Secure session cookies | `config.py`: HttpOnly, SameSite=Lax, optional Secure, 1 h lifetime | JavaScript cannot steal the cookie. |
| Session fixation defence | `session.clear()` before `login_user` | A pre-login session id is never reused. |
| XSS protection | Jinja autoescape, `textContent` in JS, CSP with no inline scripts | Attacker-controlled usernames in the logs cannot run code. |
| Content Security Policy + headers | `utils/security.add_security_headers` | Limits what the browser may load. Chart.js is served locally. |
| No client-trusted IP | `utils/security.get_client_ip` | Headers can be forged; the TCP address cannot. |
| Username enumeration defence | one generic failure message and a dummy hash check | Attackers cannot learn which usernames exist. |
| Rate limiting | Flask-Limiter on `/login` and `/register` | Slows automated guessing before app logic runs. |
| Account lockout | `auth_service.attempt_login` | Makes online password guessing impractical. |
| Intrusion detection | `detection_service.py` | Turns raw logs into alerts. |
| Input validation / length caps | `utils/validators.py` | Rejects malformed data and oversized inputs. |
| Secure errors | handlers in `app/__init__.py`, `debug=False` | No stack traces or internals shown to users. |
| CSV injection defence | `history._csv_safe` | Exported cells cannot run spreadsheet formulas. |

Known limits (good to mention in your report): lockout can be abused to lock a victim out
(a real system adds CAPTCHA or per-IP throttling); rate-limit counters are in memory and reset on
restart; SQLite suits a demo, not a high-traffic production system; use HTTPS and
`COOKIE_SECURE=1` in any real deployment.

## 8. Push to GitHub

```
git init
git add .
git commit -m "LoginGuard: login attempt monitoring system"
git branch -M main
git remote add origin https://github.com/<your-username>/login-monitoring-system.git
git push -u origin main
```
`instance/` (database and secret key) is in `.gitignore`, so no secrets are uploaded.
