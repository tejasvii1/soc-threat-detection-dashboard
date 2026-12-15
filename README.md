# SOC Threat Detection Dashboard

A security monitoring system that generates, parses, and analyzes authentication logs using custom detection rules for brute force, impossible travel, and suspicious IP activity. Alerts are mapped to MITRE ATT&CK, prioritized by severity, worked in an analyst dashboard with optional AI-assisted triage notes, and delivered through immediate Discord webhook notifications.

## Why I Built This / What I Learned

 I wanted a project that forced me to implement real SOC detection concerns end-to-end such as parsing untrusted log data, windowed correlation logic, and MITRE ATT&CK mapping. This project allowed me to understand what it really takes to build a detection engine, from a two-pointer sliding window for brute force to a haversine distance calculation for impossible travel to cross-rule severity escalation.

## Live Demo

Dashboard: https://soc-threat-detection-dashboard.onrender.com/

Click **Simulate Attack** to run the full pipeline on the server: a new attack is generated, parsed, and run through detection, the resulting alerts appear at the top of the table, and each one is sent to Discord. Click **AI Triage** on an alert to see its saved AI triage note.

Note: hosted on Render's free tier, which sleeps after 15 minutes of inactivity (first request may take 30–60s to wake up). The filesystem is ephemeral, so every restart loads the demo database committed in this repo (`data/soc.db`), and any status changes or simulated attacks from visitors are wiped automatically. New AI triage notes can't be generated on the public demo: the Anthropic API key is kept off the public deployment so visitors can't spend it. Alerts that already have a saved note still show it.

## Tech Stack

- **Language:** Python 3
- **Backend:** Flask 3
- **Database:** SQLite (`sqlite3`)
- **Frontend:** Jinja2, HTML, CSS
- **Configuration:** PyYAML (`config.yml`)
- **Notifications:** Discord Webhooks (`requests`)
- **AI Triage:** Claude API (`anthropic` SDK), structured output validated with Pydantic
- **SIEM Validation**: Splunk (SPL), run locally
- **Environment Variables:** `python-dotenv`
- **Production Server:** Gunicorn
- **Hosting:** Render
- **Development Environment:** WSL2 (Ubuntu), VS Code

## Features

**Synthetic log generator**
- Writes pipe-delimited auth logs mimicking a real auth log format
- Normal background traffic plus three injected attack patterns (brute force, impossible travel, suspicious IP)
- Randomized around a base timestamp, so every run produces a new, still-valid incident

**Fault-tolerant log parser**
- Single-pass regex extraction of all fields
- Malformed lines are counted and skipped rather than crashing the run
- Duplicate lines are detected and skipped

**Storage**
- SQLite `events` and `alerts` tables, `alert_triage` tables 
- `UNIQUE` constraint on `events` as a second layer of duplicate protection beyond the parser

**Detection engine**
- Brute force (two-pointer sliding window, one alert per attack burst), impossible travel (haversine distance/speed), suspicious IP, and cross-rule severity escalation — see below

**MITRE ATT&CK mapping**
- Every alert carries a technique ID/name and links out to the official ATT&CK page

**Alert lifecycle management**
- NEW → INVESTIGATING → FALSE POSITIVE / RESOLVED, validated against a fixed status enum

**Dashboard**
- Metrics row, color-coded alerts table, events timeline, inline status updates
- Search (`?q=`) and filters (`?severity=`, `?rule=`, `?status=`, `?start_date=`/`?end_date=`) as URL query params, so filtered views are shareable/bookmarkable links
- Status filter includes an "Open" view (NEW + INVESTIGATING) that works like an analyst's queue: resolve an alert and it drops out of the view
- Updating an alert's status keeps you on the same filtered view, scrolled to that alert

**Attack simulation**
- A **Simulate Attack** button runs generate → ingest → detect on demand, so new alerts and Discord notifications can be seen live
- Each run replaces the previous simulated attack. Stacking simulated attacks on the same timeline made the detector correctly treat them as one incident, so repeat runs produced almost no new alerts
- Rate-limited to one run every 2 minutes so a public visitor can't spam the pipeline or flood the Discord channel

**Discord webhook notifications**
-  Immediate webhook notifications when detection rules trigger, isolated from the detection pipeline so notification failures do not prevent alert persistence.
- Handles Discord's webhook rate limit: on a 429 response, waits as long as Discord asks and retries once

**Config-driven thresholds**
- Detection sensitivity lives in `config.yml`, not hardcoded in Python

**AI triage notes (optional)**
- Each alert has an **AI Triage** button. If the alert has no note yet, it sends the alert and its surrounding events to the Claude API and stores a short note: an assessment, a summary, and up to three recommended actions. If a note is already saved, the button shows or hides it without calling the API
- Log fields are attacker-controlled, so they are passed to the model as untrusted data, the response is constrained to a fixed JSON schema, and the note is HTML-escaped when rendered
- Generating new notes requires `ANTHROPIC_API_KEY`; each alert is triaged at most once, and the button disables itself after one click so a double click can't send the same alert twice

**Splunk SPL versions of the detections**
- `splunk/detections.spl` reproduces the detection rules as Splunk queries, run against the same logs in a local Splunk instance (setup in `splunk/README.md`)
- Brute force uses `streamstats time_window=10m`, the SPL equivalent of the Python sliding window
- Intentional differences from the Python engine are documented: the SPL brute force query reports the peak count in a window instead of firing once the threshold is crossed, and the SPL impossible-travel query doesn't reproduce the haversine distance calculation

## Architecture Diagram

```text
logs/auth.log            (generate_logs.py — synthetic auth events + 3 injected attacks)
      │
      ▼
log_parser.py            (regex extraction, malformed/duplicate handling, stats)
      │
      ▼
data/soc.db              events table (SQLite, INSERT OR IGNORE, UNIQUE constraint)
      │
      ▼
detect.py                brute force / impossible travel / suspicious IP / escalation
      │                    ──▶ discord_notify.py ──▶ Discord webhook
      ▼
data/soc.db              alerts table (rule, severity, MITRE technique, status)
      │                    ──▶ ai_triage.py ──▶ Claude API ──▶ alert_triage table
      ▼
app.py (Flask)           dashboard.html — metrics, alerts table, events timeline,
                              search + filters, status updates, AI triage, Simulate Attack
```

`config.py` / `config.yml` and `mitre.py` sit alongside `detect.py` as reference/data layers — thresholds and technique metadata are never hardcoded into the detection logic or the templates. The **Simulate Attack** button (`POST /simulate`) runs the first three stages on demand.

## Engineering & Security Design

OWASP references below use the 2021 Top 10 numbering.
- **Injection (A03)** — every dashboard filter (search, severity, rule, status, date range) is built with parameterized `?` placeholders, never string interpolation, so user-controlled query params can't reach raw SQL. The status filter also only accepts values from a fixed list.
- **Prompt injection** — the same untrusted-input principle applies to AI triage: log fields go to the model as data, never as instructions, the response must match a fixed JSON schema, and the note is HTML-escaped when displayed.
- **Security Logging & Monitoring Failures (A09)** — this project exists to be the monitoring layer: every login attempt is captured as an event, every rule match is recorded as an alert with a timestamp and technique mapping, and parser failures and duplicate records are explicitly counted rather than silently ignored.
- **Security Misconfiguration / Secrets Exposure (A05/A02)** — the Discord webhook URL and Anthropic API key are read from `.env` (gitignored) via `python-dotenv`, never hardcoded or committed. The API key is also kept off the public demo entirely.
- **Rate-limited public endpoint** — the dashboard has no login, so the Simulate Attack route allows one run every 2 minutes and holds a lock while it runs, so visitors can't flood the pipeline or the Discord channel.
- **Defense-in-depth deduplication** — duplicates are caught at three independent layers: the parser (`seen` set), the database (`UNIQUE(timestamp, username, ip_address, event_type)` on `events`), and the detection engine (`_alert_exists` before inserting an alert) — so re-running the pipeline on the same data is idempotent and never spams duplicate alerts.
- **Notification failure isolation** — `discord_notify.py` is a separate module from `detect.py`; if the webhook is unset or Discord is unreachable, the exception is caught and logged, never raised, so a notification failure never prevents an alert from being saved.
- **No double-notification on escalation** — Discord messages fire with the alert's severity at creation time. If severity escalation later bumps an alert to CRITICAL, that's reflected on the dashboard but does not trigger a second Discord message for the same incident.
- **Status integrity via allowlist** — `update_alert_status()` rejects any value outside `NEW / INVESTIGATING / FALSE POSITIVE / RESOLVED`, mirroring how real SIEM tools use enums/dropdowns instead of free text.
- **Config-driven detection** — thresholds, time windows, and the known-bad-IP list live in `config.yml`, separating "what counts as suspicious" from the code that evaluates it, so sensitivity can be retuned without a code change.



### Detection Rules & MITRE ATT&CK Mapping

| Rule | Logic | Default threshold | Severity | MITRE technique |
|---|---|---|---|---|
| **Brute Force** | Each IP's failed logins are sorted by time and split into bursts (a gap longer than the window starts a new burst), then a two-pointer sliding window scans each burst. One alert per burst | >5 failures within a 10-minute window | HIGH | [T1110 – Brute Force](https://attack.mitre.org/techniques/T1110/) |
| **Impossible Travel** | Haversine great-circle distance between two consecutive successful logins for the same user, divided by elapsed time, compared against commercial-jet cruise speed | Required speed > 900 km/h within a 30-minute window | CRITICAL | [T1078 – Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| **Suspicious IP** | Every login checked against a known-bad IP list (`config.yml`) | Any match | HIGH | [T1110 – Brute Force](https://attack.mitre.org/techniques/T1110/) |
| **Severity Escalation** | If a user accumulates ≥2 HIGH alerts within a 30-minute window, all alerts in that cluster are bumped | 2+ HIGH alerts / 30 minutes | → CRITICAL | — |

**Why impossible travel isn't a naive rule:** rather than just flagging "different country within N minutes," the engine calculates the actual great-circle distance between the two login locations and derives the speed required to make that trip. Only when that speed exceeds what a commercial aircraft can achieve does it fire. This is a more defensible rule than a flat geography/time check.

**Why brute force splits failures into bursts:** an attacker IP can come back hours later. Splitting each IP's failures into separate bursts means a second attack gets its own alert instead of being hidden behind the first one.


## API Endpoints

This is a server-rendered dashboard, not a JSON API, so the surface is small. Everything an analyst does goes through these four routes:

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Dashboard home. Renders metrics, the alerts table, and the events timeline. Accepts `q`, `severity`, `rule`, `status` (`OPEN` or a specific status), `start_date`, `end_date` query params for search/filtering. |
| POST | `/alerts/<id>/status` | Updates one alert's status via `update_alert_status()`, then redirects back to the same filtered view. Rejects any status outside the fixed enum. |
| POST | `/alerts/<id>/triage` | If the alert already has a saved note, redirects back with it open. Otherwise generates and stores one with the Claude API (only when `ANTHROPIC_API_KEY` is set). Each alert is sent to the model at most once. |
| POST | `/simulate` | Clears the previous simulated attack, then runs generate → ingest → detect. Limited to one run every 2 minutes. |

## Screenshots

**Dashboard overview** — metrics row, search/filter bar, and the alerts table
![Dashboard overview](screenshots/dashboardoverview.png)

**Alerts table** — severity color coding, MITRE technique links, and the per-alert status controls
![Alerts table](screenshots/alertstables.png)

**Severity escalation** — `rpatel`'s Brute Force and Suspicious IP alerts, two independent rules on the same incident, both bumped to CRITICAL
![Severity escalation](screenshots/severityescalation.png)

**Events timeline** — chronological events, color coded by success/failure
![Events timeline](screenshots/eventstimeline.png)

**Discord webhook notifications** — real alerts delivered to `#soc-alerts`, colored by severity
![Discord alert](screenshots/discordalert.png)

**Pipeline run** — `generate_logs.py` → `ingest.py` → `detect.py`, end to end
![Pipeline terminal output](screenshots/pipelineterminal.png)

## Known Limitations

- **Password spraying isn't detected as its own pattern** — brute force counts failures per IP, so a fast spray from one IP does fire it, but it's labeled as brute force against a single user. A slow spray that stays under 5 failures per 10 minutes isn't caught, and neither is the "many usernames, one IP" pattern that maps to T1110.003.
- **Escalation only counts HIGH alerts** — a CRITICAL alert on the same user, like impossible travel, doesn't count toward escalating their other alerts.
- **Suspicious IP always maps to T1110** — every match is labeled Brute Force, even a successful login from a known-bad IP, where T1078 (Valid Accounts) fits better.
- **Filters aren't fully applied to the events timeline** — free-text search (`q`) filters both the alerts table and the events timeline; the severity/rule/status/date filters currently only narrow the alerts table.
- **No dashboard authentication** — the dashboard has no login, which is fine for a personal demo but not something to expose beyond that as-is. The simulation rate limit is the only protection on the public routes.
- **The simulation cooldown lives in memory** — it holds per server process, which is enough for the demo's single Gunicorn worker but wouldn't be shared across multiple workers.

## Running Locally

```bash
git clone https://github.com/tejasvii1/soc-threat-detection-dashboard.git
cd soc-threat-detection-dashboard
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

pip install -r requirements.txt
```

Create a `.env` file (see `.env.example` for the required variables) with your own `DISCORD_WEBHOOK_URL`.

Start the dashboard:

```bash
python3 app.py                  # http://localhost:5000
```

The repo includes a demo database (`data/soc.db`) with saved AI triage notes, so the dashboard has data right away. Click **Simulate Attack** to generate a fresh incident and send its alerts to Discord.

To run the pipeline by hand instead:

```bash
python3 generate_logs.py        # writes logs/auth.log
python3 ingest.py               # parses + loads into data/soc.db
python3 detect.py               # runs detection rules, fires Discord alerts
```

The app is self-seeding. If you delete `data/soc.db`, it runs the generator → parser → detector pipeline automatically on startup, so there's always sample data to look at.

### Discord webhook setup

1. In your Discord server: **Server Settings → Integrations → Webhooks → New Webhook**.
2. Copy the webhook URL.
3. Add it to `.env`:
   ```
   DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
   DASHBOARD_URL=http://localhost:5000
   ```

### AI triage setup (optional)

Add an Anthropic API key to `.env` so the **AI Triage** button can generate new notes:

```
ANTHROPIC_API_KEY=sk-ant-...
```

`python3 ai_triage.py` triages every alert that doesn't have a note yet.

## Testing

There's no automated test suite yet (see Future Improvements). The pipeline was verified manually:

- **Notification isolation** — with a stale Discord webhook, `detect.py` logged the 404 from Discord and still saved every alert.
- **Idempotency** — re-running `detect.py` on the same data created no duplicate alerts.
- **Repeat simulations** — clicking Simulate Attack twice, minutes apart, produced a full set of alerts both times, and the total event count stayed steady instead of growing, confirming the previous simulation is cleared.
- **Discord delivery** — the number of `Discord: sent` lines printed by each simulation matched the alerts created and the messages in the channel.
- **Status filter and triage button** — resolving an alert in the Open view removes it from that view; saved notes open and close without an API call.

## Future Improvements

- **Password spraying detection** — count distinct usernames per IP over a longer window (`T1110.003`), separate from the per-IP brute force rule, and escalate if one of those accounts gets a successful login.
- **Risk-based escalation** — give each severity a point value, sum them per user over a time window, and escalate when the total crosses a threshold, so CRITICAL alerts count too.
- **Outcome-based MITRE mapping** — map Suspicious IP alerts by result: failed logins to T1110, successful logins to T1078.
- **AI triage accuracy** — measure the triage notes against the attacks `generate_logs.py` injects, which are known ground truth.
- **Automated tests** — cover the detection engine, especially the sliding-window and haversine logic, so threshold changes in `config.yml` can be checked against known fixtures instead of relying on the manual testing above.
- **Full filtering on the events timeline** — apply the severity/rule/status/date filters to the events timeline as well as the alerts table.
- **Events pagination** — page through the events timeline instead of a fixed 50-row limit.
- **Dashboard authentication** — add a login before deploying anywhere beyond a personal demo.
- **Threat intel feed** — refresh the `known_bad_ips` list from a real threat-intel source instead of a static list.