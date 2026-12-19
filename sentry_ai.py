from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import os
from scapy.all import sniff, IP, TCP, Raw
from urllib.parse import unquote_plus
from collections import defaultdict
import threading, time, subprocess, ipaddress, datetime, joblib
import pandas as pd
import numpy as np

WINDOW = 2.0
CONF_THRESHOLD = 0.60
MIN_SYN = 8
MIN_ACTIVITY = 20
WEB_CONF_THRESHOLD = 0.70
WEB_BRUTE_THRESHOLD = 5
ALERT_COOLDOWN = 3.0
FLOW_GRACE = 15.0
WEB_PORT = 8000
WEB_TARGET_PORTS = {22, 80, 8080, 5000}  # kept in sync with protected_ports via /api/protect
WEB_LABELS = {"sqli": "SQL Injection", "xss": "XSS", "cmdi": "Command Injection", "traversal": "Path Traversal"}

# severity mapping for each attack label
SEVERITY = {
    "Command Injection": "critical", "SQL Injection": "critical", "ssh_brute": "critical",
    "XSS": "high", "Path Traversal": "high", "syn_flood": "high", "Web Brute Force": "high",
    "port_scan": "medium", "Unknown Anomaly": "medium",
}

bundle = joblib.load("sentry_live_model.pkl")
model = bundle["model"]
FEATURES = bundle["features"]
web_model = joblib.load("web_model.pkl")
abundle = joblib.load("anomaly_model.pkl")
anomaly_scaler = abundle["scaler"]
anomaly_model = abundle["model"]
anomaly_threshold = abundle["threshold"]
anomaly_features = abundle["features"]
print("Loaded flow model + web model + anomaly model. Features:", FEATURES)


def new_src():
    return {"ports": set(), "syn": 0, "ack": 0, "pkts": 0, "bytes": 0,
            "syn22": 0, "syn80": 0, "login": 0, "dports": defaultdict(int)}


# user-configurable protection scope (shown in the dashboard "Surveillance active" strip)
protected_ports = ["22", "80", "5000", "8080"]
protected_addrs = ["127.0.0.1"]

src_stats = defaultdict(new_src)
flow_last_seen = {}
login_total = defaultdict(int)
login_last = {}
login_port = {}
alerts = []
blocked = set()
banned = set()          # manually banned IPs (kill-switch) — served 403 by NovaBank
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


def raise_alert(ip, attack, detail, port="—"):
    now = time.time()
    k = (ip, attack)
    if now - last_alert.get(k, 0) < ALERT_COOLDOWN:
        return
    last_alert[k] = now
    action = block(ip)
    alerts.append({
        "time": datetime.datetime.now().strftime("%H:%M:%S"),
        "ts": now,
        "ip": ip, "attack": attack, "detail": detail, "action": action,
        "port": str(port), "severity": SEVERITY.get(attack, "medium"),
    })


def inspect_http(pkt, src):
    if Raw not in pkt:
        return
    data = pkt[Raw].load.decode("utf-8", "ignore")
    if not (data.startswith("GET ") or data.startswith("POST ")):
        return
    dport = pkt[TCP].dport
    line = data.split("\r\n")[0]
    if line.startswith("POST") and "/login" in line:
        with lock:
            login_total[src] += 1
            login_last[src] = time.time()
            login_port[src] = dport
    payloads = []
    if "?" in line:
        payloads.append(line.split("?", 1)[1].rsplit(" HTTP", 1)[0])
    if data.startswith("POST") and "\r\n\r\n" in data:
        body = data.split("\r\n\r\n", 1)[1]
        if body.strip():
            payloads.append(body)
    for raw in payloads:
        decoded = unquote_plus(raw)
        pred = str(web_model.predict([decoded])[0])
        if pred != "benign":
            conf = web_model.predict_proba([decoded]).max()
            if conf >= WEB_CONF_THRESHOLD:
                with lock:
                    raise_alert(src, WEB_LABELS.get(pred, pred), f"{conf*100:.0f}% — {decoded[:45]}", port=dport)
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
                s["syn"] += 1; s["ports"].add(dport); s["dports"][dport] += 1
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


def port_label(s):
    """Human-readable target port for a network source."""
    nports = len(s["ports"])
    if nports > 10:
        return f"{nports} ports (scan)"
    if s["dports"]:
        top = max(s["dports"], key=s["dports"].get)
        return str(top)
    return "—"


def checker():
    global src_stats
    while True:
        time.sleep(WINDOW)
        now = time.time()
        with lock:
            snap = src_stats
            src_stats = defaultdict(new_src)
        rows, srcs, gate_ok, ports = [], [], [], {}
        for src, s in snap.items():
            if s["pkts"] < MIN_ACTIVITY:
                continue
            feat = src_features(s)
            rows.append([feat[c] for c in FEATURES])
            srcs.append(src)
            gate_ok.append(not (s["syn"] < MIN_SYN and s["syn22"] < 2 and len(s["ports"]) < 10))
            ports[src] = port_label(s)
        seen = {}
        if rows:
            X = pd.DataFrame(rows, columns=FEATURES)
            try:
                preds = model.predict(X)
                probs = model.predict_proba(X).max(axis=1)
            except Exception as e:
                print("predict error:", e)
                preds, probs = [None] * len(rows), [0.0] * len(rows)
            for i, src in enumerate(srcs):
                if not gate_ok[i]:
                    continue
                lab = str(preds[i])
                if lab != "normal" and probs[i] >= CONF_THRESHOLD:
                    k = (src, lab)
                    if k not in seen or probs[i] > seen[k]:
                        seen[k] = probs[i]
            for (src, lab), conf in seen.items():
                if now - flow_last_seen.get((src, lab), 0) > FLOW_GRACE:
                    with lock:
                        raise_alert(src, lab, f"{conf*100:.0f}% confidence", port=ports.get(src, "—"))
                flow_last_seen[(src, lab)] = now
            Xa = anomaly_scaler.transform(X[anomaly_features].values)
            errs = np.mean((anomaly_model.predict(Xa) - Xa) ** 2, axis=1)
            flagged = {k[0] for k in seen}
            for i, src in enumerate(srcs):
                if src in flagged:
                    continue
                if errs[i] > anomaly_threshold:
                    k = (src, "Unknown Anomaly")
                    if now - flow_last_seen.get(k, 0) > FLOW_GRACE:
                        with lock:
                            raise_alert(src, "Unknown Anomaly", f"anomaly score {errs[i]:.1f}", port=ports.get(src, "—"))
                    flow_last_seen[k] = now
        for src in list(login_total.keys()):
            if now - login_last.get(src, 0) > 30:
                login_total.pop(src, None); login_last.pop(src, None); login_port.pop(src, None)
                flow_last_seen.pop((src, "Web Brute Force"), None)
                continue
            if login_total[src] >= WEB_BRUTE_THRESHOLD:
                k = (src, "Web Brute Force")
                if now - flow_last_seen.get(k, 0) > FLOW_GRACE:
                    with lock:
                        raise_alert(src, "Web Brute Force", f"{login_total[src]} login attempts",
                                    port=login_port.get(src, "—"))
                flow_last_seen[k] = now


threading.Thread(target=checker, daemon=True).start()
threading.Thread(target=lambda: sniff(iface="lo", filter="tcp", prn=analyze, store=False), daemon=True).start()


def timeline(minutes=24):
    """Alerts bucketed per minute for the last `minutes` — feeds the time-series chart."""
    now = time.time()
    buckets = {}
    for i in range(minutes):
        t = now - (minutes - 1 - i) * 60
        label = datetime.datetime.fromtimestamp(t).strftime("%H:%M")
        buckets[label] = 0
    for a in alerts:
        age = now - a.get("ts", now)
        if age <= minutes * 60:
            label = datetime.datetime.fromtimestamp(a["ts"]).strftime("%H:%M")
            if label in buckets:
                buckets[label] += 1
    return [{"t": k, "v": v} for k, v in buckets.items()]


@app.get("/api/state")
def state():
    return {"alerts": alerts[-80:][::-1], "blocked": sorted(blocked),
            "banned": sorted(banned), "total": len(alerts),
            "timeline": timeline(),
            "protected": {"ports": protected_ports, "addrs": protected_addrs}}


@app.post("/api/protect")
async def protect(req: Request):
    """Add/remove a protected port or address. Body: {kind:'port'|'addr', value, on}."""
    d = await req.json()
    kind = d.get("kind"); val = str(d.get("value", "")).strip(); on = bool(d.get("on", True))
    if not val:
        return JSONResponse({"error": "no value"}, status_code=400)
    target = protected_ports if kind == "port" else protected_addrs
    with lock:
        if on and val not in target:
            target.append(val)
        elif not on and val in target:
            target.remove(val)
        if kind == "port":
            WEB_TARGET_PORTS.clear()
            WEB_TARGET_PORTS.update(int(p) for p in protected_ports if p.isdigit())
    return {"ports": protected_ports, "addrs": protected_addrs}


@app.post("/api/ban")
async def ban(req: Request):
    """Toggle a manual ban on an IP. Body: {"ip": "...", "on": true/false}."""
    data = await req.json()
    ip = str(data.get("ip", "")).strip()
    on = bool(data.get("on", True))
    if not ip:
        return JSONResponse({"error": "no ip"}, status_code=400)
    with lock:
        if on:
            banned.add(ip)
        else:
            banned.discard(ip)
    return {"ip": ip, "banned": ip in banned, "all": sorted(banned)}


@app.get("/api/banned")
def banned_list():
    """Polled by NovaBank to know who to 403."""
    return {"banned": sorted(banned)}


if os.path.isdir("static"):
    app.mount("/static", StaticFiles(directory="static"), name="static")


from fastapi.responses import FileResponse


@app.get("/brand.png")
def brand():
    return FileResponse("brand.png")


@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE


PAGE = r"""<!doctype html><html lang="fr" data-theme="dark"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cyber 3asses — SOC</title>
<script src="/static/react.production.min.js"></script>
<script src="/static/react-dom.production.min.js"></script>
<script src="/static/prop-types.min.js"></script>
<script src="/static/Recharts.js"></script>
<script src="/static/babel.min.js"></script>
<style>
 *{box-sizing:border-box;margin:0;padding:0}
 :root[data-theme="dark"]{
   --bg:#0b0f17;--bg2:#0e131d;--panel:#121826;--panel-h:#161d2d;--line:#222c3f;--line2:#2b3650;
   --txt:#eaf0f7;--txt2:#aab4c6;--mut:#6b7689;--accent:#2f6bff;--accent2:#1e4fd0;
   --ok:#22c55e;--grid:rgba(255,255,255,.035);
   --mesh:radial-gradient(1200px 520px at 88% -8%,rgba(47,107,255,.10),transparent 60%),
          radial-gradient(900px 500px at -5% 108%,rgba(47,107,255,.06),transparent 55%);}
 :root[data-theme="light"]{
   --bg:#eef1f7;--bg2:#f5f7fb;--panel:#ffffff;--panel-h:#fbfcfe;--line:#e3e8f1;--line2:#d3dbe8;
   --txt:#0d1526;--txt2:#44506a;--mut:#8894ab;--accent:#2f6bff;--accent2:#1e4fd0;
   --ok:#16a34a;--grid:rgba(13,21,38,.04);
   --mesh:radial-gradient(1100px 520px at 90% -10%,rgba(47,107,255,.07),transparent 60%);}
 body{font-family:'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:var(--txt);
   background:var(--mesh),
     linear-gradient(0deg,var(--grid) 1px,transparent 1px) 0 0/100% 34px,
     linear-gradient(90deg,var(--grid) 1px,transparent 1px) 0 0/34px 100%,
     var(--bg);min-height:100vh}
 .svg{stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex:0 0 auto}
 .nav{display:flex;align-items:center;gap:24px;padding:0 24px;height:64px;
   background:var(--panel);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:30}
 .brand{display:flex;align-items:center;gap:12px}
 .brand img{height:46px;width:auto;object-fit:contain;flex:0 0 auto}
 .brand .nm{font-weight:700;font-size:16px;letter-spacing:-.2px;line-height:1}
 .brand .nm span{color:var(--accent)}
 .brand .tg{font-size:10px;color:var(--mut);letter-spacing:.5px;margin-top:4px}
 .navlinks{display:flex;gap:4px;margin-left:8px}
 .navlinks a{display:flex;align-items:center;gap:7px;padding:8px 13px;border-radius:9px;
   font-size:13.5px;color:var(--txt2);font-weight:500;cursor:pointer}
 .navlinks a.active{background:var(--panel-h);color:var(--txt)}
 .navlinks a.active .svg{stroke:var(--accent)}
 .navlinks a:hover{color:var(--txt)}
 .nav .sp{flex:1}
 .nav .ctrls{display:flex;align-items:center;gap:14px}
 .status-pill{display:flex;align-items:center;gap:7px;font-size:12.5px;color:var(--txt2);
   border:1px solid var(--line);padding:6px 11px;border-radius:8px;font-weight:600}
 .status-pill .d{width:7px;height:7px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok)}
 .clock{font-size:13px;color:var(--txt2);font-variant-numeric:tabular-nums;font-weight:600}
 .iconbtn{width:36px;height:36px;border-radius:9px;border:1px solid var(--line);background:var(--panel-h);
   color:var(--txt2);display:grid;place-items:center;cursor:pointer}
 .iconbtn:hover{color:var(--txt);border-color:var(--line2)}
 .ntoggle{display:flex;align-items:center;gap:9px;font-size:12.5px;color:var(--txt2);font-weight:500}
 .sw{position:relative;width:38px;height:21px;flex:0 0 auto}
.sw input{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:pointer;z-index:2} .sl{position:absolute;inset:0;background:var(--line2);border-radius:999px;transition:.2s;cursor:pointer}
 .sl:before{content:"";position:absolute;width:15px;height:15px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.2s}
 .sw input:checked+.sl{background:var(--accent)}
 .sw input:checked+.sl:before{transform:translateX(17px)}
 .main{max-width:1440px;margin:0 auto;padding:22px 26px 40px}
 .protect{display:flex;align-items:center;gap:16px;flex-wrap:wrap;background:var(--panel);
   border:1px solid var(--line);border-radius:14px;padding:14px 18px;margin-bottom:20px}
 .protect .lead{display:flex;align-items:center;gap:10px;font-size:13.5px;color:var(--txt2);font-weight:600}
 .protect .lead .svg{stroke:var(--ok)}
 .chips{display:flex;gap:8px;flex-wrap:wrap}
 .chip{display:flex;align-items:center;gap:7px;background:var(--panel-h);border:1px solid var(--line2);
   padding:5px 11px;border-radius:8px;font-size:12.5px;font-weight:600;font-family:ui-monospace,monospace}
 .chip .x{color:var(--mut);cursor:pointer;font-size:14px;line-height:1}
 .chip .x:hover{color:#ef4444}
 .chip.addr{color:var(--accent)}
 .protect .sp{flex:1}
 .addbox{display:flex;gap:8px;align-items:center}
 .addbox input{width:140px;padding:8px 11px;background:var(--bg2);border:1px solid var(--line2);border-radius:8px;
   color:var(--txt);font-size:12.5px;font-family:ui-monospace,monospace}
 .addbox input:focus{outline:none;border-color:var(--accent)}
 .addbox button{display:flex;align-items:center;gap:6px;background:var(--accent);color:#fff;border:none;
   padding:8px 13px;border-radius:8px;font-size:12.5px;font-weight:600;cursor:pointer}
 .addbox button:hover{background:var(--accent2)}
 .kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:18px}
 .kpi{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:17px 18px}
 .kpi .top{display:flex;align-items:center;justify-content:space-between}
 .kpi .lbl{color:var(--mut);font-size:11.5px;text-transform:uppercase;letter-spacing:.5px;font-weight:600}
 .kpi .ic{width:30px;height:30px;border-radius:8px;display:grid;place-items:center;background:var(--panel-h);border:1px solid var(--line)}
 .kpi .val{font-size:30px;font-weight:700;margin-top:12px;letter-spacing:-1px}
 .kpi .delta{font-size:11.5px;margin-top:5px;color:var(--mut)}
 .kpi .delta.up{color:#ef4444}.kpi .delta.good{color:var(--ok)}
 .row{display:grid;gap:16px;margin-bottom:18px}
 .row.r1{grid-template-columns:1.9fr 1fr}
 .row.r2{grid-template-columns:2.4fr 1fr}
 .panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px}
 .panel .ph{display:flex;align-items:center;justify-content:space-between;margin-bottom:2px}
 .panel h3{font-size:14px;font-weight:700}
 .panel .sub{color:var(--mut);font-size:12px;margin-bottom:14px}
 .legend{display:flex;gap:14px;font-size:11.5px;color:var(--txt2)}
 .legend span{display:flex;align-items:center;gap:6px}
 .legend i{width:9px;height:9px;border-radius:3px;display:inline-block}
 table{width:100%;border-collapse:collapse;font-size:13px}
 th{text-align:left;padding:9px 10px;color:var(--mut);font-size:10.5px;text-transform:uppercase;letter-spacing:.5px;border-bottom:1px solid var(--line)}
 td{padding:11px 10px;border-bottom:1px solid var(--line);color:var(--txt2)}
 tr.row-i{cursor:pointer}
 tr.row-i:hover td{background:var(--panel-h)}
 .atk{display:flex;align-items:center;gap:8px;color:var(--txt);font-weight:600}
 .atk i{width:8px;height:8px;border-radius:2px;flex:0 0 auto}
 .ipm{font-family:ui-monospace,monospace;color:var(--txt)}
 .portm{font-family:ui-monospace,monospace;font-weight:600;color:var(--accent)}
 .sev{font-size:10px;font-weight:700;padding:3px 8px;border-radius:5px;text-transform:uppercase;letter-spacing:.3px}
 .sev.critical{background:rgba(239,68,68,.14);color:#f06565;border:1px solid rgba(239,68,68,.3)}
 .sev.high{background:rgba(245,158,11,.14);color:#e08c0b;border:1px solid rgba(245,158,11,.3)}
 .sev.medium{background:rgba(107,118,137,.16);color:var(--txt2);border:1px solid var(--line2)}
 .act{font-size:11px;color:var(--mut);display:flex;align-items:center;gap:5px}
 .ks li{display:flex;align-items:center;justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)}
 .ks li:last-child{border:none}
 .ks .ipn{font-family:ui-monospace,monospace;font-size:13px;display:flex;align-items:center;gap:8px}
 .ks .on{color:#f06565;font-weight:600}
 .dotr{width:7px;height:7px;border-radius:50%;background:var(--mut)}
 .dotr.red{background:#ef4444;box-shadow:0 0 7px #ef4444}
 .empty{color:var(--mut);font-size:13px;padding:20px;text-align:center}
 .toasts{position:fixed;top:76px;right:22px;z-index:50;display:flex;flex-direction:column;gap:10px}
 .toast{background:var(--panel);border:1px solid var(--line2);border-left:4px solid #ef4444;border-radius:11px;
   padding:12px 15px;box-shadow:0 18px 40px rgba(0,0,0,.35);min-width:250px;animation:sl .3s ease}
 .toast .t1{font-weight:700;font-size:13px;display:flex;align-items:center;gap:8px}
 .toast .t2{color:var(--mut);font-size:11.5px;margin-top:3px;font-family:ui-monospace,monospace}
 @keyframes sl{from{transform:translateX(120%);opacity:0}to{transform:translateX(0);opacity:1}}
 .drawer{position:fixed;top:0;right:0;height:100vh;width:360px;background:var(--panel);border-left:1px solid var(--line2);
   box-shadow:-20px 0 60px rgba(0,0,0,.35);z-index:60;padding:24px;transform:translateX(100%);transition:.25s;overflow:auto}
 .drawer.open{transform:translateX(0)}
 .drawer h2{font-size:17px;margin-bottom:2px}.drawer .x{position:absolute;top:18px;right:20px;cursor:pointer;color:var(--mut);font-size:22px}
 .drow{display:flex;justify-content:space-between;padding:12px 0;border-bottom:1px solid var(--line);font-size:13.5px}
 .drow .k{color:var(--mut)}.drow .v{font-weight:600;text-align:right;max-width:210px;word-break:break-word}
 @media(max-width:1150px){.kpis{grid-template-columns:repeat(2,1fr)}.row.r1,.row.r2{grid-template-columns:1fr}.navlinks{display:none}}
</style></head><body>
<div id="root"></div>
<script type="text/babel">
const {useState,useEffect,useRef} = React;
const {AreaChart,Area,BarChart,Bar,XAxis,YAxis,CartesianGrid,Tooltip,ResponsiveContainer,Cell} = Recharts;
const I={shield:"M12 3l7 3v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z",activity:"M22 12h-4l-3 9L9 3l-3 9H2",
 bell:"M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0",
 ban:"M4.9 4.9l14.2 14.2M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z",server:"M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01",
 alert:"M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17h.01",
 plus:"M12 5v14M5 12h14",sun:"M12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
 moon:"M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z",cpu:"M4 4h16v16H4zM9 9h6v6H9zM9 1v3M15 1v3M9 20v3M15 20v3M1 9h3M1 15h3M20 9h3M20 15h3"};
const Icon=({d,s=18})=>(<svg className="svg" viewBox="0 0 24 24" style={{width:s,height:s}}><path d={d}/></svg>);
const ATK={port_scan:'#9a7b4f',syn_flood:'#c05d5d',ssh_brute:'#7d6bbf','SQL Injection':'#b85c8a',
 'XSS':'#c8954a','Command Injection':'#c0564e','Path Traversal':'#5f78b0','Web Brute Force':'#4c93a8','Unknown Anomaly':'#8f6fb0'};
const col=a=>ATK[a]||'#6b7689';

function App(){
 const [st,setSt]=useState({alerts:[],blocked:[],banned:[],total:0,timeline:[],protected:{ports:[],addrs:[]}});
 const [theme,setTheme]=useState('dark');
 const [now,setNow]=useState(new Date());
 const [notif,setNotif]=useState(true);
 const [pIn,setPIn]=useState(''); const [aIn,setAIn]=useState('');
 const [sel,setSel]=useState(null);
 const [toasts,setToasts]=useState([]);
 const seen=useRef(new Set()); const first=useRef(true); const notifRef=useRef(true);
 useEffect(()=>{document.documentElement.setAttribute('data-theme',theme)},[theme]);
 useEffect(()=>{notifRef.current=notif},[notif]);
 useEffect(()=>{const t=setInterval(()=>setNow(new Date()),1000);return()=>clearInterval(t)},[]);
 useEffect(()=>{
  const tick=async()=>{try{
    const s=await(await fetch('/api/state')).json(); setSt(s);
    const fresh=[]; s.alerts.forEach(a=>{const id=a.ts+'|'+a.attack+'|'+a.ip;
      if(!seen.current.has(id)){seen.current.add(id); if(!first.current)fresh.push(a);}});
    first.current=false;
    if(fresh.length&&notifRef.current){
      setToasts(t=>[...fresh.map(a=>({id:a.ts+Math.random(),a})),...t].slice(0,4));}
  }catch(e){}};
  tick(); const t=setInterval(tick,1500); return()=>clearInterval(t);
 },[]);
 useEffect(()=>{if(!toasts.length)return;const t=setTimeout(()=>setToasts(x=>x.slice(0,-1)),4500);return()=>clearTimeout(t)},[toasts]);

 const [pending,setPending]=useState({});   // optimistic overrides: ip -> true/false
 const banned=new Set(st.banned||[]);
 Object.entries(pending).forEach(([ip,on])=>{on?banned.add(ip):banned.delete(ip);});
 const toggleBan=async(ip,on)=>{
   setPending(p=>({...p,[ip]:on}));
   try{await fetch('/api/ban',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip,on})});}catch(e){}
   setTimeout(()=>setPending(p=>{const n={...p};delete n[ip];return n;}),2000);
 };
 const protect=async(kind,value,on)=>{try{await fetch('/api/protect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kind,value,on})});}catch(e){}};

 const al=st.alerts; const pr=st.protected||{ports:[],addrs:[]};
 const TS=(st.timeline||[]).map(d=>({t:d.t,Menaces:d.v}));
 const byType=Object.entries(al.reduce((m,a)=>{m[a.attack]=(m[a.attack]||0)+1;return m;},{})).map(([name,value])=>({name,value})).sort((a,b)=>b.value-a.value);
 const crit=al.filter(a=>a.severity==='critical').length;
 const types=new Set(al.map(a=>a.attack)).size;

 const toTip=({active,payload,label})=>active&&payload&&payload.length?(
   <div style={{background:'var(--panel)',border:'1px solid var(--line2)',borderRadius:9,padding:'8px 11px',fontSize:12.5,color:'var(--txt)'}}>
     <div style={{color:'var(--mut)',fontSize:11,marginBottom:3}}>{label}</div><b>{payload[0].value}</b> menaces</div>):null;
 const kpi=(icon,lbl,val,delta,dcls)=>(
   <div className="kpi"><div className="top"><span className="lbl">{lbl}</span><span className="ic"><Icon d={icon} s={16}/></span></div>
     <div className="val">{val}</div><div className={"delta "+(dcls||'')}>{delta}</div></div>);

 return(<div>
  <div className="nav">
   <div className="brand"><img src="/brand.png" alt="Cyber 3asses"/>
     <div><div className="nm">Cyber <span>3asses</span></div><div className="tg">AI INTRUSION DETECTION · SOC</div></div></div>
   <div className="navlinks">
     <a className="active"><Icon d={I.activity} s={16}/>Tableau de bord</a>
     <a><Icon d={I.alert} s={16}/>Alertes</a><a><Icon d={I.server} s={16}/>Surveillance</a><a><Icon d={I.cpu} s={16}/>Modèles IA</a></div>
   <div className="sp"></div>
   <div className="ctrls">
     <div className="status-pill"><span className="d"></span>ENGINE ONLINE</div>
     <div className="clock">{now.toLocaleTimeString('fr-FR')}</div>
     <label className="ntoggle"><Icon d={I.bell} s={15}/>
       <span className="sw"><input type="checkbox" checked={notif} onChange={e=>setNotif(e.target.checked)}/><span className="sl"></span></span></label>
     <div className="iconbtn" onClick={()=>setTheme(theme==='dark'?'light':'dark')}><Icon d={theme==='dark'?I.sun:I.moon} s={17}/></div></div>
  </div>

  <div className="main">
   <div className="protect">
     <div className="lead"><Icon d={I.shield} s={17}/>Surveillance active</div>
     <div className="chips">
       {pr.ports.map((p,i)=><span className="chip" key={'p'+i}>:{p}<span className="x" onClick={()=>protect('port',p,false)}>×</span></span>)}
       {pr.addrs.map((a,i)=><span className="chip addr" key={'a'+i}>{a}<span className="x" onClick={()=>protect('addr',a,false)}>×</span></span>)}
       {pr.ports.length+pr.addrs.length===0&&<span style={{color:'var(--mut)',fontSize:12.5}}>aucune cible configurée</span>}
     </div>
     <div className="sp"></div>
     <div className="addbox">
       <input placeholder="Port (ex: 3306)" value={pIn} onChange={e=>setPIn(e.target.value)} onKeyDown={e=>{if(e.key==='Enter'&&pIn.trim()){protect('port',pIn.trim(),true);setPIn('')}}}/>
       <input placeholder="Adresse / IP" value={aIn} onChange={e=>setAIn(e.target.value)} onKeyDown={e=>{if(e.key==='Enter'&&aIn.trim()){protect('addr',aIn.trim(),true);setAIn('')}}}/>
       <button onClick={()=>{if(pIn.trim()){protect('port',pIn.trim(),true);setPIn('')}if(aIn.trim()){protect('addr',aIn.trim(),true);setAIn('')}}}><Icon d={I.plus} s={15}/>Protéger</button>
     </div>
   </div>

   <div className="kpis">
     {kpi(I.alert,"Alertes totales",st.total,"temps réel","")}
     {kpi(I.shield,"Menaces critiques",crit,"sévérité élevée","up")}
     {kpi(I.cpu,"Types détectés",types,"sur 3 modèles IA","")}
     {kpi(I.ban,"IP bloquées",st.blocked.length,"mitigation auto","good")}
   </div>

   <div className="row r1">
     <div className="panel"><div className="ph"><h3>Menaces dans le temps</h3>
        <div className="legend"><span><i style={{background:'var(--accent)'}}></i>menaces / min</span></div></div>
       <div className="sub">activité des 24 dernières minutes</div>
       <ResponsiveContainer width="100%" height={250}>
         <AreaChart data={TS} margin={{left:-18,right:12,top:6,bottom:4}}>
           <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
             <stop offset="0%" stopColor="#2f6bff" stopOpacity={0.38}/><stop offset="95%" stopColor="#2f6bff" stopOpacity={0.03}/></linearGradient></defs>
           <CartesianGrid stroke="var(--line)" vertical={false}/>
           <XAxis dataKey="t" stroke="var(--mut)" fontSize={10.5} minTickGap={28} tickLine={false} axisLine={false}/>
           <YAxis stroke="var(--mut)" fontSize={10.5} allowDecimals={false} width={38} tickLine={false} axisLine={false}/>
           <Tooltip content={toTip}/>
           <Area type="monotone" dataKey="Menaces" stroke="#2f6bff" strokeWidth={2.5} fill="url(#g)" dot={false} activeDot={{r:4}}/>
         </AreaChart></ResponsiveContainer></div>
     <div className="panel"><div className="ph"><h3>Attaques par type</h3></div><div className="sub">répartition détectée</div>
       {byType.length===0?<div className="empty">Aucune attaque détectée.</div>:
       <ResponsiveContainer width="100%" height={250}>
         <BarChart data={byType} layout="vertical" margin={{left:8,right:22}}>
           <CartesianGrid stroke="var(--line)" horizontal={false}/>
           <XAxis type="number" stroke="var(--mut)" fontSize={10.5} allowDecimals={false} tickLine={false} axisLine={false}/>
           <YAxis type="category" dataKey="name" stroke="var(--txt2)" fontSize={10.5} width={108} tickLine={false} axisLine={false}/>
           <Tooltip content={toTip} cursor={{fill:'var(--grid)'}}/>
           <Bar dataKey="value" radius={[0,4,4,0]} barSize={13}>{byType.map((e,i)=><Cell key={i} fill={col(e.name)}/>)}</Bar>
         </BarChart></ResponsiveContainer>}</div>
   </div>

   <div className="row r2">
     <div className="panel"><div className="ph"><h3>Journal des alertes</h3></div><div className="sub">cliquez une ligne pour les détails</div>
       <table><thead><tr><th>Heure</th><th>Sévérité</th><th>Attaque</th><th>IP source</th><th>Port</th><th>Détail</th><th>Action</th></tr></thead>
         <tbody>{al.length===0?<tr><td colSpan={7}><div className="empty">En attente d'attaques…</div></td></tr>:
          al.map((a,i)=>(<tr className="row-i" key={i} onClick={()=>setSel(a)}>
           <td style={{fontFamily:'ui-monospace',color:'var(--mut)'}}>{a.time}</td>
           <td><span className={"sev "+a.severity}>{a.severity}</span></td>
           <td><span className="atk"><i style={{background:col(a.attack)}}></i>{a.attack}</span></td>
           <td className="ipm">{a.ip}</td><td className="portm">{a.port}</td>
           <td style={{maxWidth:210,overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}}>{a.detail}</td>
           <td><span className="act"><span className="dotr red"></span>{a.action}</span></td></tr>))}
         </tbody></table></div>
     <div className="panel"><div className="ph"><h3>Kill-switch</h3></div><div className="sub">couper l'accès à un attaquant</div>
       {[...new Set([...st.blocked,...(st.banned||[])])].length===0?<div className="empty">Aucune IP détectée.</div>:
       <ul className="ks" style={{listStyle:'none'}}>
         {[...new Set([...st.blocked,...(st.banned||[])])].map((ip,i)=>{const on=banned.has(ip);return(
           <li key={i}><span className="ipn"><span className={"dotr"+(on?' red':'')}></span><span className={on?'on':''}>{ip}</span></span>
             <span className="sw"><input type="checkbox" checked={on} onChange={e=>toggleBan(ip,e.target.checked)}/><span className="sl"></span></span></li>);})}
       </ul>}
       <div style={{color:'var(--mut)',fontSize:11.5,marginTop:14,lineHeight:1.5}}>Un attaquant bloqué reçoit une page 403. Il ne voit plus l'application.</div></div>
   </div>
  </div>

  <div className="toasts">{toasts.map(t=>(
   <div className="toast" key={t.id} style={{borderLeftColor:col(t.a.attack)}}>
    <div className="t1"><span className={"sev "+t.a.severity}>{t.a.severity}</span>{t.a.attack}</div>
    <div className="t2">{t.a.ip} → :{t.a.port}</div></div>))}</div>

  <div className={"drawer"+(sel?" open":"")}>{sel&&<div><span className="x" onClick={()=>setSel(null)}>×</span>
    <h2>{sel.attack}</h2><div style={{color:'var(--mut)',fontSize:12.5,marginBottom:16}}>Détail de l'alerte</div>
    <div className="drow"><span className="k">Sévérité</span><span className="v"><span className={"sev "+sel.severity}>{sel.severity}</span></span></div>
    <div className="drow"><span className="k">Heure</span><span className="v">{sel.time}</span></div>
    <div className="drow"><span className="k">IP source</span><span className="v ipm">{sel.ip}</span></div>
    <div className="drow"><span className="k">Port ciblé</span><span className="v">{sel.port}</span></div>
    <div className="drow"><span className="k">Détail / payload</span><span className="v">{sel.detail}</span></div>
    <div className="drow"><span className="k">Action</span><span className="v">{sel.action}</span></div></div>}</div>
 </div>);
}
ReactDOM.createRoot(document.getElementById('root')).render(<App/>);
</script></body></html>"""
