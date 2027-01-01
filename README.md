# Detection Lab: Web Attacks with the Elastic Stack

A small home lab for practising detection engineering. It sends simulated
attacks to a deliberately vulnerable web application, collects the web server
logs in Elasticsearch, and detects the attacks with a Python script and a
Kibana dashboard.

Everything runs locally in Docker, and the attack traffic only targets the lab.

![Kibana dashboard showing the simulated attack](screenshots/dashboard.png)

## How it works

```mermaid
flowchart LR
    A[run_attacks.sh] --> N[Nginx]
    N --> J[OWASP Juice Shop]
    N -- access log --> F[Filebeat]
    F --> E[(Elasticsearch)]
    E --> K[Kibana dashboard]
    E --> P[alert_summary.py]
```

| Component | Role |
|---|---|
| OWASP Juice Shop | The vulnerable target |
| Nginx | Sits in front of Juice Shop and writes the access log |
| Filebeat | Splits each log line into fields and sends it to Elasticsearch |
| Elasticsearch | Stores the logs and makes them searchable |
| Kibana | Dashboard and investigation |
| `attacks/run_attacks.sh` | Generates the attack traffic |
| `detections/alert_summary.py` | Queries Elasticsearch and prints the alerts |
| `detections/sigma/` | The same detection logic written as Sigma rules |

## Detections

| Detection | What it looks for | Alerts at | MITRE ATT&CK |
|---|---|---|---|
| Sensitive-path scanning | Requests for paths like `/.env`, `/.git/config` or `/backup.zip` | 5 or more from one IP | T1595.003 |
| SQL injection | `UNION SELECT`, `DROP TABLE` or an encoded single quote in the URL | 1 or more | T1190 |
| Login brute force | POST requests to the login endpoint | 10 or more from one IP | T1110 |

The script looks at the last hour of logs. Result after one run of the attack
script:

```
== Sensitive-path scanning ==
  ALERT  172.18.0.1       9 suspicious requests

== SQL injection attempts ==
  ALERT  172.18.0.1       4 matching requests

== Login brute force ==
  ALERT  172.18.0.1       15 login attempts
```

![Script output with all three alerts](screenshots/alerts.png)

The Sigma rules document the logic in a portable format. In this lab, the
Python script is what actually runs the detections.

## Running it

You need Docker with Docker Compose, and about 6 GB of RAM.

```bash
# Raise the memory-map limit for Elasticsearch
sudo sysctl -w vm.max_map_count=262144

# Start the lab (the first run downloads the images)
cp .env.example .env
docker compose up -d

# Juice Shop: http://localhost:8080
# Kibana:     http://localhost:5601

# Generate the attacks, wait about 30 seconds, then run the detections
bash attacks/run_attacks.sh
sudo apt install python3-requests
python3 detections/alert_summary.py
```

To load the dashboard, open Kibana, go to **Stack Management > Saved Objects >
Import** and choose `dashboards/kibana-export.ndjson`.

Use `docker compose stop` and `docker compose start` to pause and resume the
lab. `docker compose down -v` removes it along with all its data.

## What I learned

**A rule that finds nothing may be a broken rule:** My first scanning rule
counted 404 responses, and it stayed silent while the scan was running. I
checked the status codes in Elasticsearch and there wasn't a single 404: Juice
Shop answers 200 to pages that don't exist. I changed the rule to look at which
paths were requested instead of how the server answered, and it worked. 

**Filtering matters as much as detecting:** At first, the dashboard was full of
images, scripts and background requests. The attacks were there, but I couldn't
see them until I filtered out the normal traffic.

**Suspicious-looking isn't the same as malicious:** Juice Shop requests
`/rest/admin/application-configuration` every time the page loads. A rule that
flagged every URL containing "admin" would raise an alert for every visitor.

**Default settings can expose you:** Docker published Elasticsearch and Kibana
to my whole home network, with no password. I limited the ports to localhost.

## Limitations

- All traffic comes from the same Docker address (`172.18.0.1`), so the lab
  can't show how to tell an attacker from a normal user by IP.
- The SQL injection rule flags any encoded apostrophe, so a search for
  "O'Brien" would also raise an alert.
- SQL injection in a request body isn't detected, because Nginx only logs the
  URL.
- The login rule counts all attempts, not only failed ones.
- The thresholds were chosen for this small lab. Real traffic would need tuning.

## Security note

Elasticsearch security is turned off to keep the setup simple, and the ports are
only reachable from the machine itself. Don't use this configuration outside a
local lab.
