# LoginGuard: Login Attempt Monitoring System

A web-based security tool that records every login attempt, detects suspicious behaviour such as brute-force attacks, locks accounts automatically and shows everything on a dark, interactive dashboard.

Built with **Python, Flask and SQLite** as a cybersecurity project.

> **Responsible use:** run LoginGuard only on localhost or a test environment you control. It never tracks or blocks IP addresses outside requests made to this app.

## Objective

To design and develop a web-based Login Attempt Monitoring System that protects applications against unauthorized access and brute-force attacks. The system records each attempt (username, IP address, time, status and failure reason), applies rule-based detection to find repeated failures, credential stuffing and unusual login patterns, and generates security alerts. It locks accounts after repeated failures and unlocks them after a set period.

## Features

- **Authentication:** registration, login and logout with salted password hashing and input validation.
- **Attempt logging:** username, IP address, timestamp, status and failure reason for every attempt.
- **Suspicious activity detection:** six configurable rules (see below).
- **Automatic account protection:** temporary lockout, warning message, automatic unlock and a full lockout log.
- **Security dashboard:** threat level, statistics cards and charts (attempts per hour, success vs failed, top failing IPs), recent activity and latest alerts, refreshed every 15 seconds.
- **Login history:** search, filter by status, suspicious only and date range, pagination and CSV export.
- **Security alerts:** severity levels, status workflow (open, acknowledged, resolved) and a complete history.
- **Suspicious IPs:** per-IP failures, usernames tried, alerts and risk level.
- **Account management:** user list, lock status and manual unlock (admin only).
- **Settings:** every threshold is editable from the web interface.

## Detection rules

| Rule | Default | Severity |
|---|---|---|
| Brute force: failed logins from one IP | 5 in 120 seconds | High |
| Repeated attacks on one username | 5 in 300 seconds | Medium |
| Multiple usernames tried from one IP | 3 in 300 seconds | Critical |
| Successful login after recent failures | 3 failures in 300 seconds | Critical |
| Login from a new IP for a known user | n/a | Low |
| Account locked | 5 consecutive failures, 15 minutes | High |

Matching attempts are flagged as suspicious, and the same alert is not repeated inside its time window.

## Technology stack

| Layer | Technology |
|---|---|
| Backend | Python, Flask, Flask-Login, Flask-WTF (CSRF), Flask-Limiter, Werkzeug |
| Database | SQLite |
| Frontend | HTML5, CSS3, JavaScript, Chart.js (bundled locally) |
| Tools | VS Code, Git and GitHub, pytest |

## Project structure

```
login-monitoring-system/
├── run.py                  # start the app
├── config.py               # configuration and default thresholds
├── requirements.txt
├── pytest.ini
├── app/
│   ├── __init__.py         # application factory, error handlers, seed-demo command
│   ├── extensions.py       # LoginManager, CSRFProtect, Limiter
│   ├── database.py         # SQLite connection and schema
│   ├── models.py           # User class and settings helpers
│   ├── services/           # auth_service, monitor_service, detection_service
│   ├── routes/             # auth, dashboard, history, alerts, ips, accounts, settings
│   ├── utils/              # validators, security helpers, time helpers, demo data
│   ├── templates/          # Jinja2 HTML templates
│   └── static/             # css, js (dashboard.js, main.js) and vendor/chart.umd.js
└── tests/                  # test_auth.py, test_detection.py
```

## How it works

```
Browser (HTML/CSS/JS + Chart.js)
   |  forms (POST + CSRF token)    |  fetch() JSON every 15 s
   v                               v
Routes (Flask Blueprints)
   |
Services:  auth_service -> monitor_service -> detection_service
           (login, lockout)  (records attempts)  (rules, alerts, flags)
   |
SQLite: users, login_attempts, security_alerts, lockout_events, settings
```

1. The login form is checked for a valid CSRF token and rate-limited.
2. `auth_service` checks whether the account is locked, then verifies the password hash.
3. `monitor_service` records the attempt. The IP comes from the server connection, never from client headers.
4. On failure, the counter increases and the account locks when the threshold is reached.
5. `detection_service` runs the rules and creates alerts.
6. The dashboard reads the results through a JSON endpoint and draws the charts.

## Getting started

**Requirements:** Python 3.10 or newer.

```bash
# 1. Clone the repository
git clone https://github.com/MonaLisa-20-04/login-monitoring-system.git
cd login-monitoring-system

# 2. Create and activate a virtual environment
python -m venv venv
venv\Scripts\activate            # Windows
source venv/bin/activate         # macOS / Linux

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) load demo data
flask --app run seed-demo

# 5. Run the app
python run.py
```

Open **http://127.0.0.1:5000** in your browser.

If you skip step 4, click **Create one** on the login page. The first account you register becomes the administrator.

### Demo accounts (after `seed-demo`)

| Username | Password | Role |
|---|---|---|
| admin | Admin@12345 | Admin |
| alice, bob, carol, dave | Password@123 | User (dave starts locked) |

`seed-demo` resets the attempt, alert and lockout tables. Demo IP addresses come from reserved documentation ranges, so they are not real machines.

### Run the tests

```bash
pytest
```

## Testing the features

| Feature | How to try it |
|---|---|
| Registration and validation | Open `/register` and try a weak password or an invalid email. |
| Attempt logging | Sign in, then open **Login History**. |
| Account lockout | Enter a wrong password 5 times for one user. The correct password is then refused too. |
| Auto-unlock | Set the lockout duration to 1 minute in **Settings**, lock an account, wait and sign in again. |
| Brute-force and multi-username alerts | Fail logins quickly, or with 3 different usernames, then open **Security Alerts**. |
| Filters | Use search, status, suspicious-only and date filters on **Login History**. |
| Manual unlock | As admin, use **Unlock** in **Account Management**. |
| Configurable thresholds | Change a value in **Settings**, then repeat the attack. |

On localhost every request comes from `127.0.0.1`, and the app deliberately ignores `X-Forwarded-For`. The automated tests simulate other IP addresses.

## Security measures

| Measure | Purpose |
|---|---|
| Salted password hashing (Werkzeug) | Passwords are never stored in plain text. |
| Parameterized SQL queries | Prevents SQL injection. |
| CSRF tokens, POST-only logout | Blocks forged cross-site requests. |
| HttpOnly, SameSite session cookies, 1-hour lifetime | Protects the session. |
| Session reset on login | Prevents session fixation. |
| Jinja auto-escaping, `textContent` in JavaScript, Content Security Policy | Prevents cross-site scripting. |
| Server-side client IP | Client-supplied IP headers cannot be forged. |
| Generic login error and dummy hash check | Prevents username discovery, including timing differences. |
| Rate limiting on login and registration | Slows automated guessing. |
| Input validation and length limits | Rejects malformed or oversized input. |
| Friendly error pages, debug mode off | No internal details are exposed. |
| CSV export escaping | Prevents spreadsheet formula injection. |

## Limitations

- Lockout can be abused to lock out a victim. A production system would add CAPTCHA or per-IP throttling.
- Rate-limit counters are stored in memory and do not work across multiple workers. Set `RATELIMIT_STORAGE_URI` to a Redis or Memcached URL in production.
- SQLite suits a demo or small deployment, not heavy traffic.
- For real deployments use HTTPS and set `COOKIE_SECURE=1`.

## Screenshots

Add your screenshots to `docs/screenshots/` and they will appear here.

| Dashboard | Login history |
|---|---|
<img width="1920" height="1020" alt="Screenshot 2026-12-03 115927" src="https://github.com/user-attachments/assets/af70ef42-d29c-4607-8fe9-85463388bcb9" >
 | <img width="1920" height="1020" alt="Screenshot 2026-12-03 115939" src="https://github.com/user-attachments/assets/adf0f492-9163-4f13-847f-c5db093455ef" />
 |

## Author

**Monalisha Sinha**, NSIT Bihta, Patna

## License

Created for educational purposes as a college cybersecurity project.
