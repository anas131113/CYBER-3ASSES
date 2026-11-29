from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from scapy.all import sniff, IP, TCP, Raw
from urllib.parse import unquote_plus
from collections import defaultdict
import threading, time, subprocess, ipaddress, datetime, joblib
import pandas as pd

WINDOW = 2.0
CONF_THRESHOLD = 0.60
MIN_SYN = 8
WEB_CONF_THRESHOLD = 0.70
WEB_BRUTE_THRESHOLD = 5
ALERT_COOLDOWN = 3.0
FLOW_GRACE = 15.0
WEB_PORT = 8000
WEB_TARGET_PORTS = {80, 8080, 5000}

bundle = joblib.load("sentry_live_model.pkl")
model = bundle["model"]
FEATURES = bundle["features"]
web_model = joblib.load("web_model.pkl")
print("Loaded flow model + web model. Features:", FEATURES)

def new_src():
    return {"ports": set(), "syn": 0, "ack": 0, "pkts": 0, "bytes": 0, "syn22": 0, "syn80": 0, "login": 0}

src_stats = defaultdict(new_src)
flow_last_seen = {}
login_total = defaultdict(int)
login_last = {}
alerts = []
blocked = set()
last_alert = {}
lock = threading.Lock()
app = FastAPI()

def block(ip):
    if ipaddress.ip_address(ip).is_loopback:
        blocked.add(ip)
        return "would block (loopback, safe)"
    if ip in blocked:
        return "already blocked"
    blocked.add(ip)
    subprocess.run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"])
    return "blocked (iptables)"

def raise_alert(ip, attack, detail):
    now = time.time()
    k = (ip, attack)
    if now - last_alert.get(k, 0) < ALERT_COOLDOWN:
        return
    last_alert[k] = now
    action = block(ip)
    alerts.append({
        "time": datetime.datetime.now().strftime("%H:%M:%S"),
        "ip": ip, "attack": attack, "detail": detail, "action": action,
    })

def inspect_http(pkt, src):
    if Raw not in pkt:
        return
    data = pkt[Raw].load.decode("utf-8", "ignore")
    if not (data.startswith("GET ") or data.startswith("POST ")):
        return
    line = data.split("\r\n")[0]
    if line.startswith("POST") and "/login" in line:
        with lock:
            login_total[src] += 1
            login_last[src] = time.time()
    payloads = []
    if "?" in line:
        payloads.append(line.split("?", 1)[1].rsplit(" HTTP", 1)[0])
    if data.startswith("POST") and "\r\n\r\n" in data:
        body = data.split("\r\n\r\n", 1)[1]
        if body.strip():
            payloads.append(body)
    for raw in payloads:
        decoded = unquote_plus(raw)
        if str(web_model.predict([decoded])[0]) != "benign":
            conf = web_model.predict_proba([decoded]).max()
            if conf >= WEB_CONF_THRESHOLD:
                with lock:
                    raise_alert(src, "SQL Injection", f"{conf*100:.0f}% — {decoded[:45]}")
                break

def analyze(pkt):
    if IP in pkt and TCP in pkt:
        ip = pkt[IP]; tcp = pkt[TCP]
        if tcp.sport == WEB_PORT or tcp.dport == WEB_PORT:
            return
        if tcp.dport in WEB_TARGET_PORTS:
            inspect_http(pkt, ip.src)
        fl = str(tcp.flags); L = len(pkt); dport = tcp.dport
        with lock:
            s = src_stats[ip.src]
            s["pkts"] += 1; s["bytes"] += L
            if "S" in fl and "A" not in fl:
                s["syn"] += 1; s["ports"].add(dport)
                if dport == 22: s["syn22"] += 1
                if dport == 80: s["syn80"] += 1
            if "A" in fl:
                s["ack"] += 1

def src_features(s):
    nports = len(s["ports"]); syn = s["syn"]; pkts = s["pkts"]; byt = s["bytes"]
    return {
        "n_ports": nports, "n_syn": syn, "n_ack": s["ack"],
        "n_packets": pkts, "n_bytes": byt, "syn22": s["syn22"], "syn80": s["syn80"],
        "avg_size": (byt / pkts if pkts else 0.0),
        "syn_per_port": (syn / nports if nports else 0.0),
    }

def checker():
    global src_stats
    while True:
        time.sleep(WINDOW)
        now = time.time()
        with lock:
            snap = src_stats
            src_stats = defaultdict(new_src)
        rows, srcs = [], []
        for src, s in snap.items():
            if s["pkts"] <= 0:
                continue
            if s["syn"] < MIN_SYN and s["syn22"] < 2 and len(s["ports"]) < 10:
                continue
            feat = src_features(s)
            rows.append([feat[c] for c in FEATURES])
            srcs.append(src)
        if rows:
            X = pd.DataFrame(rows, columns=FEATURES)
            try:
                preds = model.predict(X)
                probs = model.predict_proba(X).max(axis=1)
            except Exception as e:
                print("predict error:", e)
                preds, probs = [], []
            seen = {}
            for src, label, conf in zip(srcs, preds, probs):
                lab = str(label)
                if lab != "normal" and conf >= CONF_THRESHOLD:
                    k = (src, lab)
                    if k not in seen or conf > seen[k]:
                        seen[k] = conf
            for (src, lab), conf in seen.items():
                if now - flow_last_seen.get((src, lab), 0) > FLOW_GRACE:
                    with lock:
                        raise_alert(src, lab, f"{conf*100:.0f}% confidence")
                flow_last_seen[(src, lab)] = now
        for src in list(login_total.keys()):
            if now - login_last.get(src, 0) > 30:
                login_total.pop(src, None); login_last.pop(src, None)
                flow_last_seen.pop((src, "Web Brute Force"), None)
                continue
            if login_total[src] >= WEB_BRUTE_THRESHOLD:
                k = (src, "Web Brute Force")
                if now - flow_last_seen.get(k, 0) > FLOW_GRACE:
                    with lock:
                        raise_alert(src, "Web Brute Force", f"{login_total[src]} login attempts")
                flow_last_seen[k] = now

threading.Thread(target=checker, daemon=True).start()
threading.Thread(target=lambda: sniff(iface="lo", filter="tcp", prn=analyze, store=False), daemon=True).start()

@app.get("/api/state")
def state():
    return {"alerts": alerts[-50:][::-1], "blocked": sorted(blocked), "total": len(alerts)}

@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE

PAGE = """
<!doctype html><html><head><meta charset="utf-8"><title>Cyber 3asses</title>
<style>
 body{margin:0;background:#0b1020;color:#e5e9f0;font-family:system-ui,sans-serif}
 header{padding:18px 28px;background:#111831;border-bottom:2px solid #1d4ed8}
 h1{margin:0;font-size:22px}h1 span{color:#3b82f6}
 .sub{color:#8b93a7;font-size:13px;margin-top:4px}
 .wrap{display:flex;gap:20px;padding:24px;flex-wrap:wrap}
 .card{background:#111831;border:1px solid #1e293b;border-radius:12px;padding:18px;flex:1;min-width:320px}
 .card h2{margin:0 0 12px;font-size:15px;color:#9fb3d1}
 table{width:100%;border-collapse:collapse;font-size:14px}
 th,td{text-align:left;padding:9px 8px;border-bottom:1px solid #1e293b}
 th{color:#6b7694;font-weight:600;font-size:12px;text-transform:uppercase}
 .ip{font-family:monospace;color:#f59e0b}
 .badge{color:#fff;padding:3px 9px;border-radius:999px;font-size:12px;background:#7f1d1d}
 .ok{background:#1e3a8a;color:#bfdbfe;padding:3px 9px;border-radius:999px;font-size:12px}
 .big{font-size:34px;font-weight:700;color:#3b82f6}
 .blocked li{font-family:monospace;color:#fca5a5;padding:4px 0;list-style:none}
</style></head><body>
<header><h1>CYBER <span>3ASSES</span></h1><div class="sub">IDPS intelligent · détection réseau + web par IA · temps réel</div></header>
<div class="wrap">
 <div class="card" style="max-width:220px;flex:0"><h2>Alertes totales</h2><div class="big" id="total">0</div></div>
 <div class="card"><h2>Alertes de l'IA</h2>
  <table><thead><tr><th>Heure</th><th>Attaque</th><th>IP source</th><th>Détail</th><th>Action</th></tr></thead>
  <tbody id="rows"></tbody></table></div>
 <div class="card" style="max-width:260px;flex:0"><h2>IP bloquées</h2><ul class="blocked" id="blocked"></ul></div>
</div>
<script>
const COLORS = {port_scan:'#78350f',syn_flood:'#7f1d1d',ssh_brute:'#4c1d95','SQL Injection':'#831843','Web Brute Force':'#0e7490'};
async function tick(){
 const s = await (await fetch('/api/state')).json();
 document.getElementById('total').textContent = s.total;
 document.getElementById('rows').innerHTML = s.alerts.map(a=>
   `<tr><td>${a.time}</td><td><span class="badge" style="background:${COLORS[a.attack]||'#7f1d1d'}">${a.attack}</span></td>
    <td class="ip">${a.ip}</td><td>${a.detail}</td><td><span class="ok">${a.action}</span></td></tr>`).join('');
 document.getElementById('blocked').innerHTML = s.blocked.map(ip=>`<li>⛔ ${ip}</li>`).join('') || '<li style="color:#5b667d">aucune</li>';
}
setInterval(tick, 1500); tick();
</script></body></html>
"""