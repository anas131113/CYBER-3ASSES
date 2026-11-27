# 🛡️ Cyber 3asses

**An AI-powered Network Intrusion Detection & Prevention System (IDPS).**

> *"3assas"* (عسّاس) is Tunisian for *watchman* — and it watches your network, then **assesses** every connection with machine learning.

Cyber 3asses sniffs live network traffic, extracts per-connection features, and uses a trained machine-learning model to classify each flow as normal or malicious — then automatically blocks the attacker and shows everything on a real-time SOC dashboard. No signatures, no hand-written rules: the detection is learned.

---

## 🎯 What it does

```
Attacker                 Victim + Cyber 3asses (Ubuntu)
 nmap / Scapy  ─────▶   ┌──────────────────────────────────────┐
 Paramiko              │  1. Capture live packets (Scapy)       │
                       │  2. Build flow features                │
                       │  3. AI classifies the flow (ML)        │
                       │  4. Block attacker (iptables)          │
                       │  5. Show on SOC dashboard (FastAPI)    │
                       └──────────────────────────────────────┘
```

Everything happens in real time, inside an isolated lab.

---

## ✨ Features

- **Live packet capture & flow reconstruction** from raw traffic (Scapy)
- **AI-based detection** — a Random Forest model classifies each connection
- **Automatic prevention (IPS)** — malicious IPs are blocked with `iptables`
- **Real-time SOC dashboard** — live alerts, attack type, confidence, blocked IPs
- **Two trained models:**
  - **Benchmark model** — trained on the public **CICIDS2017** dataset (7 attack types, ~99% accuracy)
  - **Live model** — trained on traffic captured in our own lab, so it matches real-time detection perfectly

---

## 🔓 Attacks & detection

| Attack | Layer | How it's launched | How it's detected |
|---|---|---|---|
| Port Scan | Network | `nmap` | Flow features → ML |
| SYN Flood | Transport | Scapy | Flow features → ML |
| SSH Brute Force | Application | Paramiko | Flow features → ML |
| SQL Injection *(planned)* | Web | DVWA | HTTP payload inspection |

All attacks are performed **only against our own machines in an isolated lab.**

---

## 🧠 The machine learning

- **Features:** per-flow statistics — duration, forward/backward packets & bytes, packets/sec, SYN/ACK/PSH flag counts, average packet size.
- **Model:** `RandomForestClassifier` (scikit-learn).
- **Training data:** CICIDS2017 (benchmark) + our own captured lab traffic (live).
- The live model is trained with the **exact same feature extractor** used at runtime, so there's no train/serve mismatch.

---

## 🧰 Tech stack

Python · Scapy · scikit-learn · pandas · FastAPI · iptables · Docker (DVWA target)

---

## 📁 Project structure

| File | Role |
|---|---|
| `sniff_test.py` | Minimal packet sniffer (capture proof) |
| `sentry.py` | First rule-based detector |
| `sentry_web.py` | Rule-based detection + dashboard |
| `sentry_ai.py` | **Main app** — flow extractor + AI detection + dashboard + IPS |
| `capture.py` | Records labeled lab traffic → `data_live.csv` |
| `train.py` | Trains on CICIDS2017 (benchmark model) |
| `train_live.py` | Trains on live-friendly feature subset |
| `train_own.py` | Trains on our own captured data (live model) |
| `syn_flood.py` | SYN flood attack (Scapy) |
| `ssh_brute.py` | SSH brute force attack (Paramiko) |

---

## 🚀 Setup & usage

```bash
# 1. Environment
python3 -m venv venv
source venv/bin/activate
pip install scapy fastapi uvicorn scikit-learn pandas xgboost joblib paramiko

# 2. Train the live model on captured data
python train_own.py

# 3. Run Cyber 3asses (needs root for packet capture + iptables)
sudo venv/bin/python -m uvicorn sentry_ai:app --host 0.0.0.0 --port 8000

# 4. Open the dashboard
#    http://127.0.0.1:8000

# 5. Launch an attack (from another terminal / machine)
nmap <target-ip>
sudo venv/bin/python syn_flood.py
sudo venv/bin/python ssh_brute.py
```

---

## 🗺️ Roadmap

- [ ] SQL Injection attack + HTTP payload-based detector
- [ ] Autoencoder for unknown / zero-day attacks
- [ ] React dashboard + Wazuh integration
- [ ] Two-machine demo (Kali attacker → Ubuntu defender)

---

## 👤 Author

**Anas Mokdad** — Cybersecurity Engineering student, TEK-UP University (Tunisia)
Project for the *Python Security* module.

> ⚠️ For educational use only. All attacks must be run in an isolated, authorized lab.