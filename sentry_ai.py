from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from scapy.all import sniff, IP, TCP
import threading, time, subprocess, ipaddress, datetime, joblib
import pandas as pd

WINDOW = 2.0
FLOW_TIMEOUT = 10.0
CONF_THRESHOLD = 0.40
WEB_PORT = 8000            # ignore the dashboard's own traffic

bundle = joblib.load("sentry_live_model.pkl")
model = bundle["model"]
FEATURES = bundle["features"]
print("Loaded AI model with features:", FEATURES)

flows = {}
alerts = []
blocked = set()
alerted = set()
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

def canon(a_ip, a_pt, b_ip, b_pt):
    return tuple(sorted([(a_ip, a_pt), (b_ip, b_pt)]))

def analyze(pkt):
    if IP in pkt and TCP in pkt:
        ip = pkt[IP]; tcp = pkt[TCP]
        if tcp.sport == WEB_PORT or tcp.dport == WEB_PORT:
            return
        key = canon(ip.src, tcp.sport, ip.dst, tcp.dport)
        now = float(pkt.time)
        fl = str(tcp.flags)
        length = len(pkt)
        with lock:
            f = flows.get(key)
            if f is None:
                f = flows[key] = {"init": (ip.src, tcp.sport), "src": ip.src,
                                  "first": now, "last": now, "fp": 0, "bp": 0,
                                  "fb": 0, "bb": 0, "syn": 0, "ack": 0, "psh": 0}
            f["last"] = now
            if (ip.src, tcp.sport) == f["init"]:
                f["fp"] += 1; f["fb"] += length
            else:
                f["bp"] += 1; f["bb"] += length
            if "S" in fl: f["syn"] += 1
            if "A" in fl: f["ack"] += 1
            if "P" in fl: f["psh"] += 1

def features_of(f):
    dur = (f["last"] - f["first"]) * 1e6
    dur_s = dur / 1e6
    tp = f["fp"] + f["bp"]; tb = f["fb"] + f["bb"]
    rate = lambda x: x / dur_s if dur_s > 0 else 0.0
    return {
        "Flow Duration": dur,
        "Total Fwd Packets": f["fp"],
        "Total Backward Packets": f["bp"],
        "Total Length of Fwd Packets": f["fb"],
        "Total Length of Bwd Packets": f["bb"],
        "Flow Bytes/s": rate(tb),
        "Flow Packets/s": rate(tp),
        "Fwd Packets/s": rate(f["fp"]),
        "Bwd Packets/s": rate(f["bp"]),
        "SYN Flag Count": f["syn"],
        "ACK Flag Count": f["ack"],
        "PSH Flag Count": f["psh"],
        "Average Packet Size": (tb / tp if tp > 0 else 0.0),
    }

def checker():
    while True:
        time.sleep(WINDOW)
        wall = time.time()
        with lock:
            items = list(flows.items())
        if not items:
            continue
        rows, srcs = [], []
        for key, f in items:
            feat = features_of(f)
            rows.append([feat[c] for c in FEATURES])
            srcs.append(f["src"])
        X = pd.DataFrame(rows, columns=FEATURES)
        try:
            preds = model.predict(X)
            probs = model.predict_proba(X).max(axis=1)
            from collections import Counter
            print("[debug] flows:", len(preds), "| predictions:", dict(Counter(str(p) for p in preds)))
        except Exception as e:
            print("predict error:", e)
            continue
        for src, label, conf in zip(srcs, preds, probs):
            if str(label) != "normal" and conf >= CONF_THRESHOLD:
                if (src, str(label)) in alerted:
                    continue
                alerted.add((src, str(label)))
                action = block(src)
                alerts.append({
                    "time": datetime.datetime.now().strftime("%H:%M:%S"),
                    "ip": src, "attack": str(label),
                    "detail": f"{conf*100:.0f}% confidence", "action": action,
                })
        with lock:
            for key, f in items:
                if wall - f["last"] > FLOW_TIMEOUT:
                    flows.pop(key, None)

threading.Thread(target=checker, daemon=True).start()
threading.Thread(target=lambda: sniff(iface="lo", filter="tcp", prn=analyze, store=False), daemon=True).start()

@app.get("/api/state")
def state():
    return {"alerts": alerts[-50:][::-1], "blocked": sorted(blocked), "total": len(alerts)}

@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE

PAGE = """
<!doctype html><html><head><meta charset="utf-8"><title>SENTRY SOC — AI</title>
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
<header><h1>SENTRY <span>SOC · IA</span></h1><div class="sub">Détection par intelligence artificielle (Random Forest) · temps réel</div></header>
<div class="wrap">
 <div class="card" style="max-width:220px;flex:0"><h2>Alertes totales</h2><div class="big" id="total">0</div></div>
 <div class="card"><h2>Alertes de l'IA</h2>
  <table><thead><tr><th>Heure</th><th>Attaque (IA)</th><th>IP source</th><th>Confiance</th><th>Action</th></tr></thead>
  <tbody id="rows"></tbody></table></div>
 <div class="card" style="max-width:260px;flex:0"><h2>IP bloquées</h2><ul class="blocked" id="blocked"></ul></div>
</div>
<script>
const COLORS = {port_scan:'#78350f',syn_flood:'#7f1d1d',ssh_brute:'#4c1d95'};async function tick(){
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