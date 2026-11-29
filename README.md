<div align="center">

# 🛡️ CYBER 3ASSES

### AI-Powered Intrusion Detection & Prevention System (IDPS) · Mini-SOC

*Simulate real attacks → detect them live with AI → auto-block the attacker → watch it all on a real-time SOC dashboard.*

![Python](https://img.shields.io/badge/Python-3.10-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-engine-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-dashboard-61dafb?logo=react&logoColor=black)
![scikit-learn](https://img.shields.io/badge/scikit--learn-ML-f7931e?logo=scikitlearn&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-packet%20capture-red)
![License](https://img.shields.io/badge/license-educational-lightgrey)

</div>

---

## 📖 Overview

**Cyber 3asses** is a self-contained, AI-driven mini-SOC built for the *Projet Python* module at **TEK-UP University**. It combines the two project tracks — **NIDS (Project 1)** and **intelligent SOC (Project 5)** — into one live system.

It doesn't use hand-written signature rules. Instead, three machine-learning models watch live network and web traffic, classify attacks in real time, and trigger automatic mitigation — all visualised on a React security-operations dashboard.

```
┌──────────────┐     attacks      ┌──────────────┐    detections    ┌──────────────┐
│   Attacker   │ ───────────────▶ │   NovaBank   │ ───────────────▶ │    SENTRY    │
│  (scripts /  │   SQLi · XSS     │ (vuln. target│   packet +       │   AI engine  │
│   manual)    │   brute · scan   │   Flask app) │   HTTP sniffing  │  + dashboard │
└──────────────┘                  └──────────────┘                  └──────┬───────┘
                                         ▲                                  │
                                         │        403 / iptables block      │
                                         └──────────────────────────────────┘
```

---

## ✨ Features

- **9 attack types detected** across **3 AI models**
- **Live React SOC dashboard** — charts, severity levels, target ports, dark/light mode, toast alerts
- **Automatic mitigation** — iptables drop on detection
- **Manual kill-switch** — one click serves a `403 Access Denied` page to any attacker
- **Zero-day detection** — an autoencoder flags attacks it was never trained on
- **Fully offline** — React/Recharts libraries vendored locally; no internet needed to run

---

## 🧠 Detection Engine — how it works

| Model | Type | Catches | Technique |
|-------|------|---------|-----------|
| **Flow model** | RandomForest (supervised) | `port_scan`, `syn_flood`, `ssh_brute` | Per-source windowed flow features (SYN rate, ports, packet stats) |
| **Web model** | LogisticRegression + TF-IDF | `SQL Injection`, `XSS`, `Command Injection`, `Path Traversal` | Character n-gram text classification of HTTP payloads |
| **Rate rule** | Heuristic | `Web Brute Force` | Cumulative failed-login counter per source |
| **Autoencoder** | MLP (unsupervised) | `Unknown Anomaly` (zero-day) | Reconstruction error on traffic it has never seen |

**Pipeline:** Scapy sniffs the interface → packets aggregated into 2-second per-source windows → 9 flow features extracted → models score each window → alert raised + attacker auto-blocked → pushed to the dashboard.

---

## 🗂️ Project structure

```
Cyber 3asses/
├── sentry_ai.py            # Main engine + React SOC dashboard (FastAPI)
├── target_app.py           # NovaBank — vulnerable Flask target app
├── static/                 # Vendored React / Recharts / Babel (offline)
├── attacks/                # Attack simulations
│   ├── syn_flood.py        #   SYN flood (Scapy)
│   ├── ssh_brute.py        #   SSH brute force (Paramiko)
│   ├── web_brute.py        #   Web login brute force
│   ├── web_attacks.py      #   XSS / command injection / path traversal
│   ├── sqli_attack.py      #   SQL injection
│   └── mystery_attack.py   #   Novel flood (tests zero-day detection)
├── training/               # Model training
│   ├── capture_agg.py      #   Capture live flow features → data_live.csv
│   ├── train_own.py        #   Train flow model (RandomForest)
│   ├── train_web.py        #   Train web payload model (multi-class)
│   └── train_autoencoder.py#   Train anomaly model (autoencoder)
├── *.pkl                   # Trained models
└── archive/                # Earlier prototypes
```

---

## 🚀 Getting started

### Requirements
```bash
python3 -m venv venv
source venv/bin/activate
pip install fastapi uvicorn scapy scikit-learn pandas numpy joblib flask paramiko requests
```

### Run (3 terminals)

**1. Target app — NovaBank**
```bash
python3 target_app.py
# → http://0.0.0.0:5000
```

**2. SENTRY — AI engine + dashboard** (needs root for packet capture)
```bash
sudo venv/bin/python -m uvicorn sentry_ai:app --host 0.0.0.0 --port 8000
# → http://0.0.0.0:8000
```

**3. Launch an attack**
```bash
python3 attacks/web_attacks.py        # XSS, cmdi, traversal
python3 attacks/syn_flood.py          # SYN flood
sudo venv/bin/python attacks/mystery_attack.py   # zero-day test
```

Open **http://0.0.0.0:8000** and watch the alerts land in real time.

---

## 🎯 Testing from NovaBank (manual, no scripts)

Log in / search on NovaBank to trigger detections by hand:

| Attack | Where | Input |
|--------|-------|-------|
| **SQLi login bypass** | `/login` username | `admin' -- ` |
| **SQLi data leak** | dashboard search | `' UNION SELECT username, password FROM users -- ` |
| **XSS** | dashboard search | `<script>alert('hacked')</script>` |
| **Command injection** | dashboard search | `; cat /etc/passwd` |
| **Path traversal** | dashboard search | `../../../../etc/passwd` |
| **Brute force** | `/login` | submit wrong passwords 6+ times |

---

## 🧯 Mitigation

- **Automatic:** on detection, SENTRY runs `iptables -I INPUT -s <ip> -j DROP`.
- **Manual kill-switch:** tick an IP in the dashboard's *IP bloquées · kill-switch* panel → NovaBank serves that IP a styled **403 Access Denied** page. Untick to restore access.

> On localhost all traffic is `127.0.0.1`, so blocking is simulated (`would block (loopback, safe)`). Real kernel-level blocking applies in a two-machine setup (attacker on a separate host, e.g. Kali).

---

## 📊 Dashboard

The SOC dashboard (served at `/`) is a self-contained React app featuring:

- **KPI cards** — total alerts, critical threats, attack types, blocked IPs
- **Charts** — attacks by type, attack distribution, top targeted ports
- **Alert log** — time, severity, attack, source IP, **target port**, detail, action
- **Detail drawer** — click any alert for full payload / confidence / port
- **Kill-switch** — manual ban toggles per IP
- **Dark / light** mode, live clock, toast notifications

---

## 👥 Team

Project for the *Projet Python* module — TEK-UP University.
**Anas Mokdad · Nesrine Ben Dhafer · Dhia Albouchi**

---

<div align="center">
<sub>⚠️ NovaBank is intentionally vulnerable and for educational use only. Do not deploy it anywhere real.</sub>
</div>
