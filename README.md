# UNO Q Sentinel

**Version: 1.3.2**

A local-first **AI honeypot and physical network threat monitor** for Arduino UNO Q.

UNO Q runs the dashboard, the small language model, the rule engine, and the
physical LED state. A PC or phone is only the controller/viewer. No camera,
microphone, or additional sensor is required.

![Dashboard with custom test lab](docs/dashboard-high-custom.png)

## What it does

- Exposes a small set of decoy TCP/HTTP services ("honeypot").
- Collects connection and payload events.
- Detects suspicious behavior with a deterministic rule engine.
- Runs **Qwen3.5 0.8B locally on UNO Q** to turn a batch of events into a
  four-section incident analysis with deterministic statistics.
- Drives the 8×13 LED matrix over Bridge/RPC:
  - LOW: wobbling circle
  - MEDIUM: wobbling triangle
  - HIGH: wobbling X
- Sends an immediate **HIGH** risk alert to a phone through **ntfy**, once per
  high episode.
- Sends a follow-up AI-analysis notification when the full report is ready.
- Provides a dashboard test lab with presets and a custom combination builder.

The LLM is **not** the detector. The rule engine makes the risk decision first;
the LLM is an analyst/reporting layer.

## Architecture

```mermaid
flowchart LR
    A[Phone / PC browser] -->|WebSocket + HTTP| B[UNO Q Linux]
    B --> C[Honeypot services]
    C --> D[Event store]
    D --> E[Rule engine]
    E --> F[Risk score + alert hold]
    F -->|Bridge / RPC| G[STM32 MCU]
    G --> H[8x13 LED matrix]
    F -->|WebSocket| A
    F -->|HIGH only| I[ntfy.sh]
    I --> J[Phone notification]

    K[Optional raw pcap sidecar] -->|POST /event| D
    L[PC lab simulator] -->|real test traffic| C
```

More detail:

```text
Honeypot TCP/HTTP services
        │ connection / payload events
        ▼
Event queue + rolling windows
        │
        ▼
Rule engine
  ├─ multiple ports
  ├─ repeated SSH attempts
  ├─ malicious HTTP paths
  ├─ same-port connection rate
  └─ single-port data/volume flood
        │
        ├─ LED matrix
        ├─ Web dashboard
        ├─ ntfy phone push (HIGH)
        └─ Qwen3.5 0.8B summary
```

## Features

- Arduino App Lab app using `arduino:web_ui` + `arduino:llm`
- On-device `llamacpp:Qwen3.5-0.8B-Q4_0`
- Honeypot ports:
  - `2222` — fake SSH
  - `2323` — fake Telnet
  - `8081` — fake HTTP
  - `9000`–`9004` — generic decoy TCP
- Rule engine:
  - 3+ ports in 30 seconds → MEDIUM
  - 5+ ports in 30 seconds → HIGH
  - repeated SSH attempts → HIGH
  - known malicious HTTP paths → HIGH
  - high same-port connection rate → MEDIUM/HIGH
  - single-port data flood → HIGH
- Per-connection evidence flags (`http_request`, `ssh_attempt`,
  `telnet_attempt`, `flood`) so a large flood event still carries its protocol
  evidence.
- Multi-signal risk scoring (v1.2.0): highest rule score plus a small
  multi-signal bonus, capped at 100.
- 45-second alert hold so the dashboard and LED remain visible long enough for
  the LLM to finish
- Dashboard event timeline and AI analyst card
- **說明** button beside `REAL-TIME THREAT LEVEL` opens a built-in rule book
  with trigger thresholds, score definitions, level bands, and examples
- Attack analytics panel: top sources, top ports, event-type mix, 60-minute
  trend chart, and sampled LOW/MEDIUM/HIGH time distribution
- SQLite-backed event history (newest 2,000 events, survives App restarts)
  with JSON and CSV export
- AI analyses with event data are saved as SQLite incident reports and can be
  downloaded as HTML or Markdown from the dashboard
- AI analysis waits for the event burst to settle, returns four sections
  (摘要 / 證據 / 研判 / 建議), and is accompanied by deterministic event
  statistics on the dashboard.
- ntfy phone subscription
- Dashboard test lab:
  - medium-risk scan
  - high-risk scan + malicious HTTP + SSH
  - single-port flood
  - custom port/connection/payload combination
- Optional privileged raw IPv4/TCP capture sidecar

## Risk scoring (v1.2.0)

Rules run in a 30-second window per source IP. The base score is the highest
matched rule score. The rule engine groups matched conditions into five
evidence categories:

| Category | Rules included |
|---|---|
| `volume` | single-port data flood / abnormal data volume |
| `recon` | 3+ ports / suspected port scan (5+ ports) |
| `rate` | same-port high connection rate / short-window event burst |
| `web` | malicious HTTP path |
| `auth` | repeated SSH attempts |

For each source:

```text
base  = max(matched rule scores)
final = min(100, base + 5 × (active_categories - 1))
```

Examples:

- single-connection flood: `base 85`, 1 category → **85**
- flood + port scan: `base 85`, 2 categories → **90**
- flood + scan + malicious HTTP: `base 85`, 3 categories → **95**
- flood + scan + HTTP + SSH (plus connection-rate evidence): **100**

The highest rule score remains 85, so a single severe signal still raises HIGH,
while an attack touching multiple categories can reach 100. The rule reasons
include `多訊號加成 +N` when the bonus applies.

When a single connection both floods data and carries HTTP or SSH evidence, the
stored event keeps one primary type (`data_flood`) and carries flags such as
`http_request=true` or `ssh_attempt=true`. This preserves protocol evidence
without duplicating events or double-counting connections.

The same thresholds and scores are available in the dashboard from the
**說明** button beside `REAL-TIME THREAT LEVEL`:

![Risk rule-book dialog](docs/rules-book.png)

## AI analysis

![AI analysis with deterministic statistics](docs/dashboard-v1.2.1.png)

- The rule engine sends the immediate HIGH alert; the AI report is an
  additional, slower layer and never controls the risk score or LED level.
- The immediate HIGH alert is sent once per high episode instead of repeating
  every 60 seconds while the same alert hold is active.
- Automatic AI analysis waits 10 seconds (`LLM_SETTLE_SEC`) and then uses global
  statistics plus up to 8 recent events. Manual **立即分析事件**
  (`POST /api/analyze`) bypasses the settle delay.
- Only one LLM analysis runs at a time. Requests arriving while a worker is
  running are not queued: automatic triggers are dropped and manual
  `POST /api/analyze` returns `{"ok": false, "busy": true}`. The 60-second
  automatic-analysis cooldown starts when the worker finishes.
- Manual analysis is rejected with `{"ok": false, "empty": true}` when no event
  arrived in the last 45 seconds. A successful placeholder run that never
  calls the model does not consume cooldown.
- Failed LLM calls back off exponentially: 120, 240, 480, then 600 seconds by
  default. A successful analysis clears the failure state; manual analysis can
  still override the backoff. The backoff base and cap can be changed with
  `LLM_FAILURE_BACKOFF_BASE_SEC` and `LLM_FAILURE_BACKOFF_MAX_SEC`.
- `/api/state.llm` exposes `worker_busy`, `failure_count`, and
  `backoff_remaining_sec`. If an analysis is still running after a reset, the
  dashboard keeps the manual analysis button disabled and shows "收尾中" until
  the invalidated worker finishes.
- The LLM is asked for four sections: 摘要、證據、研判、建議. The model is
  instructed to use only the supplied rule results, statistics, and events and
  to treat event fields as untrusted data.
- Deterministic statistics (event count, ports, services, HTTP/SSH evidence,
  payload bytes, rule score split) are returned separately in
  `state.llm.stats` and shown on the dashboard.
- Successful analyses with at least one event are saved as incident reports
  (newest 200) with up to 100 newest events from the analysis window.
- The LLM brick's conversation history is cleared before each analysis, so
  repeated incident analyses do not accumulate previous prompts. Failures log
  the real exception and expose a sanitized copy at `state.llm.error`.
- When an automatic HIGH analysis completes, UNO Q sends a follow-up ntfy
  notification with the four-section report. Identical analysis payloads are
  suppressed.
- The AI follow-up has an ASCII notification title and a UTF-8 Chinese body
  (HTTP headers cannot safely carry Chinese text).
- The defaults are 240 output tokens and a 240-second timeout; they can be
  overridden with `LLM_MAX_TOKENS` and `LLM_TIMEOUT_SEC`.

## Repository layout

```text
unoq_security_tower/
  app.yaml
  python/main.py              honeypot, rules, API, LLM, LED, ntfy
  python/event_store.py       SQLite event/report/analytics storage and export helpers
  python/report_render.py     standalone HTML/Markdown report renderer
  assets/                     dashboard UI
  sketch/sketch.ino           Bridge/RPC LED matrix driver
  attack_simulator.py         PC lab traffic generator
  capture/
    capture_agent.py          optional raw IPv4/TCP capture
    run_capture.sh            Docker launcher for the capture helper
    README.md
  README.md                   app-level notes
docs/
  dashboard-high-custom.png
  dashboard-medium.png
  dashboard-v1.2.0.png
  dashboard-v1.2.1.png
  rules-book.png
  report-example.png
  analytics-panel.png
README.md
THIRD_PARTY_NOTICES.md
CHANGELOG.md
VERSION
.gitignore
```

## Deployment environment

| Component | Requirement |
|---|---|
| Board | Arduino UNO Q with Wi-Fi, App Lab / `arduino-app-cli` |
| Tested App CLI | `0.14.1` |
| Board storage | At least ~1 GB free; first launch downloads the ~507 MB LLM model |
| Board internet | Required for model download and ntfy HTTPS |
| PC | Windows, macOS, or Linux; ADB for USB deployment/forwarding |
| PC Python | Python 3.10+ only for `attack_simulator.py`; uses only the standard library |
| Phone | ntfy app (Android/iOS) for push notifications |
| Network | Board and PC/phone on the same LAN; board needs outbound HTTPS |
| Camera/sensors | **Not required** |
| Optional raw capture | Docker on UNO Q and `NET_RAW` capability |
| Dashboard port | `7000` inside the app; `17000` over ADB forwarding |
| Honeypot ports | `2222`, `2323`, `8081`, `9000`–`9004` |

### Before deploying

- The board must have App Lab installed.
- The default LLM model is downloaded automatically by the `arduino:llm`
  brick. Allow time for the first start.
- The default ntfy topic is a demo topic. Change it before using the project on
  a real network.
- Do not expose the honeypot ports or `/event` API to the public internet. The
  ingest endpoint is intentionally unauthenticated for this lab version.

## Operation steps

### 1. Clone the repository

```bash
git clone https://github.com/sunshine9653240/unoq-sentinel.git
cd unoq-sentinel
```

### 2. Deploy the app to UNO Q

With ADB:

```bash
adb devices -l
adb -s <BOARD_SERIAL> shell "mkdir -p /home/arduino/ArduinoApps"
adb -s <BOARD_SERIAL> push ./unoq_security_tower /home/arduino/ArduinoApps/
```

Or use SCP:

```bash
scp -r ./unoq_security_tower arduino@<BOARD_IP>:/home/arduino/ArduinoApps/
```

### 3. Start the app

```bash
adb -s <BOARD_SERIAL> shell \
  "arduino-app-cli app start /home/arduino/ArduinoApps/unoq_security_tower"
```

Check status and logs:

```bash
adb -s <BOARD_SERIAL> shell "arduino-app-cli app ps"
adb -s <BOARD_SERIAL> shell \
  "arduino-app-cli app logs /home/arduino/ArduinoApps/unoq_security_tower"
```

The first start downloads and loads `Qwen3.5-0.8B-Q4_0`. Wait until the app is
`running` and the dashboard responds.

### 4. Open the dashboard

Same LAN:

```text
http://<BOARD_IP>:7000/
```

USB-only:

```bash
adb -s <BOARD_SERIAL> forward tcp:17000 tcp:7000
```

```text
http://127.0.0.1:17000/
```

### 5. Subscribe the phone to alerts

1. Install the **ntfy** app on the phone.
2. Subscribe to the topic configured in
   `unoq_security_tower/python/main.py` (`NTFY_TOPIC`).
3. Open the dashboard and click **測試推播**.
4. A successful request returns `ok: true` and the dashboard changes to
   **已送出**.

Default demo topic:

```text
unoq-sentinel-7f4c2d91
```

Change `NTFY_TOPIC` before deployment. For a private ntfy server, also change
`NTFY_SERVER`.

The current alert policy is:

- MEDIUM → dashboard and LED only
- HIGH → dashboard, LED, and phone push
- HIGH notifications are rate-limited to one per 60 seconds

### 6. Run a test

From the dashboard:

- **模擬中風險** — three ports
- **模擬高風險** — all ports + SSH + malicious HTTP
- **模擬單端口洪水** — one port + large junk payload
- **自訂測試組合** — choose ports, connections per port, payload KB, delay,
  and optional malicious HTTP path

From a PC on the same LAN:

```bash
python unoq_security_tower/attack_simulator.py --host <BOARD_IP>
```

The simulator uses only Python's standard library. It generates real test
traffic to the honeypot; it does not inject fake dashboard events.

### 7. Optional raw packet capture

The normal App Lab container does not have `CAP_NET_RAW`. The optional helper
runs on the UNO Q host through Docker:

```bash
adb -s <BOARD_SERIAL> shell
cd /home/arduino/ArduinoApps/unoq_security_tower/capture
sh run_capture.sh <BOARD_IP>
```

It uses:

```text
--network host --user 0 --cap-add NET_RAW
```

It captures IPv4/TCP traffic addressed to the board and POSTs event summaries
to `/event`.

This is **not** full-subnet packet capture. In managed Wi-Fi mode the board can
only see traffic to/from itself and broadcast/multicast traffic. For full-LAN
visibility, use a mirrored switch port, router flow export, or a monitor-mode
adapter.

## Custom test API

The dashboard's custom builder calls:

```http
POST /api/simulate-custom
Content-Type: application/json

{
  "ports": [9000, 9001, 9002],
  "connections": 1,
  "payload_bytes": 0,
  "delay_ms": 80,
  "malicious_http": false
}
```

Limits enforced by the backend:

- ports: only exposed honeypot ports
- `connections`: `1–20` per port
- `payload_bytes`: `0–131072`
- `delay_ms`: `0–500`
- `malicious_http`: boolean

## API endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/state` | Version, threat/score composition, LLM phase/sections/stats/error, ports, ntfy topic |
| GET | `/api/events` | Newest 50 stored events |
| GET | `/api/events/export?format=json` | Download stored history as JSON |
| GET | `/api/events/export?format=csv` | Download stored history as CSV |
| GET | `/api/analyses?limit=20` | List saved AI incident report metadata |
| GET | `/api/analyses/export?format=html\|md&id=N` | Download a saved AI incident report (defaults to the latest) |
| GET | `/api/analytics` | Source, port, event-type, trend, and level analytics |
| POST | `/api/history/clear` | Delete stored events, saved AI reports, and level samples |
| POST | `/event` | Ingest external router/Syslog/pcap events |
| POST | `/api/reset` | Reset live threat state to LOW; keep events, reports, and level samples |
| POST | `/api/simulate` | High-risk preset |
| POST | `/api/simulate-medium` | Medium-risk preset |
| POST | `/api/simulate-flood` | Single-port flood preset |
| POST | `/api/simulate-custom` | Custom test combination |
| POST | `/api/test-notify` | Send an ntfy test |
| POST | `/api/analyze` | Force an immediate manual AI analysis (no AI phone push; returns busy while one is running, or empty when there are no recent events) |

External event example:

```bash
curl -X POST http://<BOARD_IP>:7000/event \
  -H 'Content-Type: application/json' \
  -d '{"source":"192.168.0.25","service":"router","event":"port_scan","port":22,"detail":"blocked by firewall"}'
```

## Event history

- Stored in SQLite at `/app/data/sentinel_events.db` inside the App mount.
- Keeps the newest 2,000 events by timestamp; older rows are pruned
  automatically. The database uses WAL mode.
- The live rule engine keeps using its in-memory window. `/api/reset` clears
  that live state without deleting persisted events, saved reports, or level
  samples.
- The dashboard shows the newest 50 stored events after a reload and has
  buttons to download JSON/CSV or clear the history.
- CSV export includes all stored fields, a UTF-8 BOM, and neutralises cells
  that could be interpreted as spreadsheet formulas.
- The dashboard's **重置狀態** button resets live detection state and keeps
  history; **清除歷史** deletes stored events, saved AI reports, and level
  samples.

## AI incident reports (v1.2.4)

- Successful AI analyses with at least one event are saved in the same SQLite
  database as incident reports. The newest 200 reports are kept by default;
  set `SENTINEL_ANALYSIS_LIMIT` to change it.
- Each report stores the score composition, level, rule reasons, deterministic
  statistics, the four AI sections, and the newest 100 events from the
  analysis window.
- The dashboard's **INCIDENT REPORTS** selector lets you choose a saved report
  and download it as a self-contained HTML file or Markdown. The report
  survives App restarts; `/api/reset` preserves it, while **清除歷史** clears
  reports together with events and level samples.
- Report endpoints:
  - `GET /api/analyses?limit=20`
  - `GET /api/analyses/export?format=html&id=1`
  - `GET /api/analyses/export?format=md&id=1`
- Report HTML embeds no scripts or external resources, escapes untrusted event
  fields, sends a restrictive CSP header, and is print-friendly.

![Example incident report](docs/report-example.png)

## Attack analytics (v1.3.0)

- The dashboard's **ATTACK ANALYTICS** panel and `GET /api/analytics` expose:
  - total retained events, unique sources, unique ports, and the observed
    event period;
  - a 60-minute event trend in one-minute buckets;
  - the top 5 sources with first/last seen, distinct-port count, saved-report
    count, and a **重複來源** badge when a source is the primary source in at
    least two saved AI reports;
  - the top 8 ports with their dominant service, and the event-type mix.
- LOW/MEDIUM/HIGH time distribution is computed from a 30-second level sample
  kept for 24 hours. A sample row stores only timestamp, level, and score.
  Sampling starts when v1.3.0 runs, so older events are not reconstructed.
- `/api/reset` preserves these samples. **清除歷史** clears them along with
  events and AI reports.
- The analytics panel refreshes every 15 seconds and has no external chart or
  JavaScript dependencies.

![Attack analytics panel](docs/analytics-panel.png)

## Detection scope

This version is intentionally small. It covers:

- multiple destination ports
- repeated SSH attempts
- known malicious HTTP paths
- same-port connection rate
- large payload / single-port volume

It does **not** yet cover:

- UDP/ICMP floods
- slow/distributed scans
- advanced SQLi/XSS/command-injection parsing
- ARP/DHCP/DNS attacks
- full-LAN lateral movement
- authenticated event ingestion

Those require additional telemetry and rules. The rule engine controls the
alert; the LLM is advisory and can be unavailable without breaking detection.

## Troubleshooting

### App is not running

```bash
adb -s <BOARD_SERIAL> shell "arduino-app-cli app ps"
adb -s <BOARD_SERIAL> shell \
  "arduino-app-cli app logs /home/arduino/ArduinoApps/unoq_security_tower"
```

Check that the board has enough free disk and that another App is not occupying
the same ports.

### Dashboard still shows old UI

The assets use cache-busting query strings. Hard-refresh the browser
(`Ctrl + F5` on Windows). 

### No phone notification

- Check that the phone subscribed to the exact topic.
- Click **測試推播**.
- Confirm the board has outbound HTTPS access.
- Check the app log for `ntfy notification sent: 200`.

### Raw capture permission error

Run it through `capture/run_capture.sh`; the helper needs `--user 0` and
`--cap-add NET_RAW`. It is separate from the normal App Lab container.

## Tested environment

- Arduino UNO Q with App CLI `0.14.1`
- `arduino:llm` default `llamacpp:Qwen3.5-0.8B-Q4_0`
- Web dashboard served on port `7000`
- Version 1.3.2 verified on UNO Q:
  - `/api/analyze` rejected a no-event run with `empty: true`, and a subsequent
    medium simulation still triggered automatic analysis after the normal
    settle delay;
  - after a reset during a running analysis, `worker_busy` remained true and
    the dashboard showed "收尾中" with the analyze button disabled; the
    invalidated worker finished after about 90.6 seconds without saving a
    report;
  - after stopping the LLM runner, a manual analysis failed with
    `failure_count = 1` and a 120-second backoff; a medium simulation during
    that backoff did not trigger automatic analysis; the runner and App were
    restored afterward.
- Version 1.3.1 verified on UNO Q:
  - an 80.3-second automatic LLM analysis was running when a manual
    `POST /api/analyze` returned `{"ok": false, "busy": true}` and two
    additional medium simulations were started; the analysis start time did not
    change and report #5 was saved;
  - after the analysis completed, a new medium simulation did not trigger
    another automatic analysis during the 60-second cooldown window;
  - the dashboard disabled the manual analysis button while running and
    re-enabled it when the analysis completed, with no browser JavaScript
    exceptions.
- Version 1.3.0 verified on UNO Q:
  - `/api/analytics` returned 545 retained events, 2 sources, 8 ports, 60
    one-minute trend points, top sources, top ports, event-type counts, and
    level samples;
  - after a second medium-risk analysis saved report #2, the top source
    `127.0.0.1` showed `reports = 2` and `recurring = true`; the level mix was
    LOW 70% / MEDIUM 30% across 10 samples at the time of the check;
  - the analytics panel rendered all cards at 1600×1200 and 430×900 with no
    browser JavaScript exceptions; the report selector offered both saved
    reports;
  - after restarting the App, both saved reports and the collected level
    samples remained in SQLite (16 samples at the check);
  - the report data remained available through `/api/analyses` and both
    HTML/Markdown downloads returned HTTP 200 with attachment headers.
- Report checks on v1.2.4: an automatic medium-risk analysis saved report #1
  (5 events), the report survived an App restart, and the dashboard showed its
  HTML/Markdown export URLs.
- Earlier feature checks: scoring and notifications on v1.2.0, LLM
  memory-reset on v1.2.1, rule-book UI on v1.2.2, and LED animation on v1.2.3.
  The LED thread starts after restart; frame tests covered the circle, triangle,
  and X across every ±2-column wobble offset.
- A custom 7-port × 20-connection × 128 KB test produced `HIGH 100/100`
  (`base 85 + bonus 20`) with all five evidence categories. The on-device model
  returned all four Chinese analysis sections plus deterministic statistics,
  and the immediate HIGH push and the AI follow-up push both returned HTTP 200
  (`notification.count = 1`, `notification.ai_count = 1`, `ai_ok = true`).
- AI analysis took roughly 66–118 seconds on the test board, in addition to
  the 10-second settle window. The rule alert and LED state do not wait for it.

## Third-party notices

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

No project-specific license is declared in this repository. Third-party
components retain their original licenses.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).
