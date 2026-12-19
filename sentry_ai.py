from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import os
from scapy.all import sniff, IP, TCP, Raw
from urllib.parse import unquote_plus
from collections import defaultdict
import threading, time, subprocess, ipaddress, datetime, joblib, re
import pandas as pd
import numpy as np

WINDOW = 2.0
CONF_THRESHOLD = 0.60
MIN_SYN = 8
MIN_ACTIVITY = 20
WEB_CONF_THRESHOLD = 0.70
WEB_BRUTE_THRESHOLD = 5
# --- Dedup tuning (seconds): higher = fewer repeated alerts, lower = faster re-firing ---
# ALERT_COOLDOWN: minimum gap between two alerts for the same (ip, attack), all detectors.
# FLOW_GRACE: network / anomaly / brute-force only. The same (ip, attack) must be quiet this
#   long before it alerts again. The checker runs every WINDOW (2 s), so:
#     below 2.0 -> alerts in every window where the attack is seen (each nmap run shows up,
#                  but one long attack also repeats about every 2 s)
#     2.5 - 15  -> one long attack = one alert, but quick re-runs are merged into it
ALERT_COOLDOWN = 1.0
FLOW_GRACE = 1.9
WEB_PORT = 8000
WEB_TARGET_PORTS = {22, 80, 8080, 5000}  # kept in sync with protected_ports via /api/protect
WEB_LABELS = {"sqli": "SQL Injection", "xss": "XSS", "cmdi": "Command Injection", "traversal": "Path Traversal"}

# Probes too short for the character n-gram model to score reliably (a lone ' peaks at 63%).
# Only checked when the model itself found nothing in the request.
SHORT_PROBES = [
    # quote that opens or closes a value: '  1'  test'  ')  ';  '--   (not O'Brien or l'eau)
    (re.compile(r"^\s*'[\s;)#-]*$|^[\w.@-]{1,32}'[\s;)#-]*$"), "sqli"),
    # value that starts with a shell separator and a command: ;ls  |id  && whoami
    (re.compile(r"^\s*(?:;|\|\|?|&&?)\s*(?:ls|id|whoami|cat|pwd|uname|ps|dir|ping|curl|wget|nc|sh|bash|sleep|env|ifconfig|netstat)(?:\s|$)"), "cmdi"),
]
MAX_POST_BUFFER = 16384   # bytes kept while waiting for the rest of a split POST
POST_BUFFER_TTL = 10.0    # seconds before an unfinished POST is dropped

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
login_alerted = {}       # login_total value at the last Web Brute Force alert
pending_posts = {}       # (src, sport, dst, dport) -> [bytes so far, first seen]; sniffer thread only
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


def post_complete(buf):
    """True once the headers and the whole Content-Length body have arrived."""
    head, sep, body = buf.partition(b"\r\n\r\n")
    if not sep:
        return False
    m = re.search(rb"(?im)^content-length:\s*(\d+)", head)
    return len(body) >= (int(m.group(1)) if m else 0)


def classify_payload(raw):
    """Return (label, detail) if a query string or body looks like an attack, else None.

    The model was trained on bare values, and a "q=" prefix pulls short payloads towards
    benign, so each parameter value is scored on its own as well as the whole string.
    """
    decoded = unquote_plus(raw)
    values = [unquote_plus(part.split("=", 1)[-1]) for part in raw.split("&")[:50]]
    texts = [decoded] + [v for v in values if v.strip() and v != decoded]
    for text, probs in zip(texts, web_model.predict_proba(texts)):
        i = probs.argmax()
        if web_model.classes_[i] != "benign" and probs[i] >= WEB_CONF_THRESHOLD:
            return str(web_model.classes_[i]), f"{probs[i]*100:.0f}% — {decoded[:45]}"
    for text in values:
        for pattern, label in SHORT_PROBES:
            if pattern.search(text):
                return label, f"short probe — {decoded[:45]}"
    return None


def inspect_http(pkt, src):
    if Raw not in pkt:
        return
    chunk = bytes(pkt[Raw].load)
    tcp = pkt[TCP]
    dport = tcp.dport
    key = (src, tcp.sport, pkt[IP].dst, dport)
    now = time.time()
    if chunk.startswith((b"GET ", b"POST ")):
        pending_posts.pop(key, None)
        line = chunk.split(b"\r\n", 1)[0].decode("utf-8", "ignore")
        if line.startswith("POST") and "/login" in line:
            with lock:
                login_total[src] += 1
                login_last[src] = now
                login_port[src] = dport
    elif key in pending_posts:
        chunk = pending_posts.pop(key)[0] + chunk
    else:
        return
    # Browsers and python-requests often send POST headers and body in separate packets:
    # hold the request until the body is there, otherwise the payload is never seen.
    if chunk.startswith(b"POST ") and len(chunk) < MAX_POST_BUFFER and not post_complete(chunk):
        for k in [k for k, v in pending_posts.items() if now - v[1] > POST_BUFFER_TTL]:
            del pending_posts[k]
        pending_posts[key] = [chunk, now]
        return
    data = chunk.decode("utf-8", "ignore")
    line = data.split("\r\n")[0]
    payloads = []
    if "?" in line:
        payloads.append(line.split("?", 1)[1].rsplit(" HTTP", 1)[0])
    if data.startswith("POST") and "\r\n\r\n" in data:
        body = data.split("\r\n\r\n", 1)[1]
        if body.strip():
            payloads.append(body)
    for raw in payloads:
        hit = classify_payload(raw)
        if hit:
            label, detail = hit
            with lock:
                raise_alert(src, WEB_LABELS.get(label, label), detail, port=dport)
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
                login_alerted.pop(src, None)
                flow_last_seen.pop((src, "Web Brute Force"), None)
                continue
            # count only attempts made since the last alert, so a finished run does not keep re-firing
            if login_total[src] - login_alerted.get(src, 0) >= WEB_BRUTE_THRESHOLD:
                login_alerted[src] = login_total[src]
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


@app.get("/brand_mark.png")
def brand_mark():
    return FileResponse("brand_mark.png")


@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE


PAGE = r"""<!doctype html><html lang="fr" data-theme="dark"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cyber 3asses — SOC</title>
<link rel="icon" href="/brand_mark.png">
<script src="/static/react.production.min.js"></script>
<script src="/static/react-dom.production.min.js"></script>
<script src="/static/prop-types.min.js"></script>
<script src="/static/Recharts.js"></script>
<script src="/static/babel.min.js"></script>
<style>
 *{box-sizing:border-box;margin:0;padding:0}
 html{scrollbar-gutter:stable}
 :root[data-theme="dark"]{color-scheme:dark;
   --bg:#0b0f17;--bg2:#0e131d;--panel:#121826;--panel-h:#161d2d;--line:#222c3f;--line2:#2b3650;
   --txt:#eaf0f7;--txt2:#aab4c6;--mut:#7f8a9e;--accent:#2f6bff;--accent2:#1e4fd0;--accent-t:#6d97ff;
   --soft:rgba(47,107,255,.12);--ok:#22c55e;--red:#f06565;--amb:#e08c0b;--grid:rgba(255,255,255,.035);
   --shadow:0 10px 26px rgba(0,0,0,.28);
   --mesh:radial-gradient(1200px 520px at 88% -8%,rgba(47,107,255,.10),transparent 60%),
          radial-gradient(900px 500px at -5% 108%,rgba(47,107,255,.06),transparent 55%);}
 :root[data-theme="light"]{color-scheme:light;
   --bg:#eef1f7;--bg2:#f5f7fb;--panel:#ffffff;--panel-h:#f6f8fc;--line:#e3e8f1;--line2:#d3dbe8;
   --txt:#0d1526;--txt2:#44506a;--mut:#69758c;--accent:#2f6bff;--accent2:#1e4fd0;--accent-t:#1e4fd0;
   --soft:rgba(47,107,255,.09);--ok:#16a34a;--red:#cf3636;--amb:#a86200;--grid:rgba(13,21,38,.04);
   --shadow:0 10px 26px rgba(13,21,38,.09);
   --mesh:radial-gradient(1100px 520px at 90% -10%,rgba(47,107,255,.07),transparent 60%);}
 body{font-family:'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:var(--txt);
   background:var(--mesh),
     linear-gradient(0deg,var(--grid) 1px,transparent 1px) 0 0/100% 34px,
     linear-gradient(90deg,var(--grid) 1px,transparent 1px) 0 0/34px 100%,
     var(--bg);min-height:100vh;overflow-x:hidden}
 button,input{font:inherit;color:inherit}
 button{cursor:pointer;background:none;border:none}
 :focus-visible{outline:2px solid var(--accent);outline-offset:2px}
 .mono{font-family:ui-monospace,Menlo,Consolas,monospace}
 .svg{stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex:0 0 auto}

 /* navbar */
 .nav{display:flex;align-items:center;gap:22px;padding:0 24px;height:64px;
   background:var(--panel);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:30}
 .brand{display:flex;align-items:center;flex:0 0 auto;border-radius:9px;padding:4px 0;transition:transform .2s}
 .brand:hover{transform:scale(1.02)}
 .brand img{height:40px;width:auto;display:block}
 .brand .mark{display:none;width:34px;object-fit:cover;object-position:left}
 /* the logo lettering is navy: give it a light plate on the dark theme */
 [data-theme="dark"] .brand{background:#f5f7fb;padding:4px 10px}
 .navlinks{display:flex;gap:4px;align-self:stretch}
 .navlinks button{position:relative;display:flex;align-items:center;gap:8px;padding:0 13px;
   font-size:13.5px;color:var(--txt2);font-weight:600;white-space:nowrap;transition:color .18s,background .18s}
 .navlinks button:after{content:"";position:absolute;left:10px;right:10px;bottom:-1px;height:2px;background:var(--accent);
   transform:scaleX(0);transition:transform .25s ease}
 .navlinks button:hover{color:var(--txt);background:var(--panel-h)}
 .navlinks button.active{color:var(--txt)}
 .navlinks button.active:after{transform:scaleX(1)}
 .navlinks button.active .svg{stroke:var(--accent)}
 .sp{flex:1}
 .ctrls{display:flex;align-items:center;gap:14px;flex:0 0 auto}
 .status-pill{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--txt2);white-space:nowrap;
   border:1px solid var(--line);padding:6px 11px;border-radius:8px;font-weight:600}
 .status-pill .d{width:7px;height:7px;border-radius:50%;background:var(--ok);animation:pulse 2s infinite}
 .status-pill.off{color:var(--red)}
 .status-pill.off .d{background:#ef4444;animation:none}
 @keyframes pulse{0%{box-shadow:0 0 0 0 rgba(34,197,94,.5)}70%,100%{box-shadow:0 0 0 7px rgba(34,197,94,0)}}
 .clock{font-size:13px;color:var(--txt2);font-variant-numeric:tabular-nums;font-weight:600}
 .iconbtn{width:36px;height:36px;border-radius:9px;border:1px solid var(--line);background:var(--panel-h);
   color:var(--txt2);display:grid;place-items:center;transition:.18s}
 .iconbtn:hover{color:var(--txt);border-color:var(--accent)}
 .iconbtn:active{transform:scale(.94)}
 .ntoggle{display:flex;align-items:center;gap:9px;color:var(--txt2)}
 .sw{position:relative;display:inline-block;width:38px;height:21px;flex:0 0 auto}
 .sw input{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:pointer;z-index:2}
 .sl{position:absolute;inset:0;background:var(--line2);border-radius:999px;transition:.2s}
 .sl:before{content:"";position:absolute;width:15px;height:15px;left:3px;top:3px;background:#fff;border-radius:50%;
   box-shadow:0 1px 3px rgba(0,0,0,.3);transition:.2s}
 .sw:hover .sl{filter:brightness(1.15)}
 .sw input:checked+.sl{background:var(--accent)}
 .sw.danger input:checked+.sl{background:#ef4444}
 .sw input:checked+.sl:before{transform:translateX(17px)}
 .sw input:focus-visible+.sl{outline:2px solid var(--accent);outline-offset:2px}

 /* views */
 .main{max-width:1440px;margin:0 auto;padding:24px 26px 44px}
 .view{animation:view .32s cubic-bezier(.2,.7,.3,1)}
 @keyframes view{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
 .vh{margin-bottom:18px}
 .vh h1{font-size:21px;font-weight:700;letter-spacing:-.4px}
 .vh p{color:var(--mut);font-size:13px;margin-top:4px;max-width:75ch;line-height:1.5}
 .kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:16px}
 .kpi,.panel,.model{background:var(--panel);border:1px solid var(--line);border-radius:14px;min-width:0}
 .kpi,.model{transition:transform .2s,border-color .2s,box-shadow .2s}
 .kpi:hover,.model:hover{transform:translateY(-3px);border-color:var(--accent);box-shadow:var(--shadow)}
 .kpi{padding:17px 18px}
 .kpi .top{display:flex;align-items:center;justify-content:space-between}
 .kpi .lbl{color:var(--txt2);font-size:13px;font-weight:600}
 .ic{width:32px;height:32px;border-radius:8px;display:grid;place-items:center;background:var(--soft);color:var(--accent-t);flex:0 0 auto}
 .kpi .val{font-size:32px;font-weight:700;margin-top:8px;letter-spacing:-1px}
 .kpi .val span{display:inline-block}
 .kpi .bump{animation:bump .45s ease}
 @keyframes bump{35%{transform:scale(1.12);color:var(--accent-t)}}
 .kpi .delta{font-size:12px;margin-top:4px;color:var(--mut)}
 .kpi .delta.up{color:var(--red)}.kpi .delta.good{color:var(--ok)}
 .row{display:grid;gap:16px;margin-bottom:16px}
 .row.r1{grid-template-columns:1.9fr 1fr}
 .row.r2{grid-template-columns:1.4fr 1fr;align-items:start}
 .panel{padding:18px}
 .ph{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:2px}
 .panel h3{font-size:14.5px;font-weight:700}
 .panel .sub{color:var(--mut);font-size:12.5px;margin-bottom:14px;line-height:1.5}
 .link{color:var(--accent-t);font-size:12.5px;font-weight:600;padding:5px 9px;border-radius:7px;transition:.18s;white-space:nowrap}
 .link:hover{background:var(--soft)}
 .tip{background:var(--panel);border:1px solid var(--line2);border-radius:9px;padding:8px 11px;font-size:12.5px;color:var(--txt)}
 .tip div{color:var(--mut);font-size:11px;margin-bottom:3px}

 /* alerts */
 .tw{overflow-x:auto}
 table{width:100%;border-collapse:collapse;font-size:13px}
 th{text-align:left;padding:9px 10px;color:var(--mut);font-size:12px;font-weight:600;border-bottom:1px solid var(--line);white-space:nowrap}
 td{padding:11px 10px;border-bottom:1px solid var(--line);color:var(--txt2);transition:background .15s}
 td.nw{white-space:nowrap}
 tbody tr:last-child td{border-bottom:none}
 tr.row-i{cursor:pointer}
 tr.row-i:hover td,tr.row-i:focus-visible td{background:var(--panel-h)}
 tr.row-i:focus-visible{outline-offset:-2px}
 tr.row-i.new td{animation:flash 2.2s ease-out}
 @keyframes flash{from{background:rgba(47,107,255,.24)}}
 td.det{max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
 .atk{display:flex;align-items:center;gap:8px;color:var(--txt);font-weight:600;white-space:nowrap}
 .sq{width:8px;height:8px;border-radius:2px;flex:0 0 auto;display:inline-block}
 .ipm{font-family:ui-monospace,monospace;color:var(--txt)}
 .portm{font-family:ui-monospace,monospace;font-weight:600;color:var(--accent-t)}
 .sev{display:inline-block;font-size:11.5px;font-weight:700;padding:2px 8px;border-radius:5px;border:1px solid}
 .sev.critical{background:rgba(239,68,68,.14);color:var(--red);border-color:rgba(239,68,68,.3)}
 .sev.high{background:rgba(245,158,11,.14);color:var(--amb);border-color:rgba(245,158,11,.3)}
 .sev.medium{background:rgba(107,118,137,.16);color:var(--txt2);border-color:var(--line2)}
 .act{font-size:12px;color:var(--mut);display:flex;align-items:center;gap:6px}
 .dotr{width:7px;height:7px;border-radius:50%;background:var(--mut);flex:0 0 auto;transition:.2s}
 .dotr.red{background:#ef4444}
 .empty{color:var(--mut);font-size:13px;padding:30px 20px;text-align:center}
 .filters{display:flex;flex-direction:column;gap:12px;padding-bottom:14px;margin-bottom:6px;border-bottom:1px solid var(--line)}
 .fl{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
 .fl .k{font-size:12.5px;color:var(--mut);font-weight:600;width:62px}
 .search{position:relative;flex:1;min-width:220px;max-width:460px}
 .search .svg{position:absolute;left:11px;top:50%;transform:translateY(-50%);color:var(--mut);pointer-events:none}
 .inp{width:100%;padding:9px 12px;background:var(--bg2);border:1px solid var(--line2);border-radius:8px;
   color:var(--txt);font-size:13px;transition:border-color .18s,box-shadow .18s}
 .inp::placeholder{color:var(--mut)}
 .inp:hover{border-color:var(--mut)}
 .inp:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--soft)}
 .search .inp{padding-left:35px}
 .fb{display:inline-flex;align-items:center;gap:7px;padding:6px 11px;border-radius:8px;border:1px solid var(--line2);
   font-size:12.5px;font-weight:600;color:var(--txt2);background:var(--panel-h);transition:.18s}
 .fb:hover{border-color:var(--accent);color:var(--txt)}
 .fb:active{transform:scale(.97)}
 .fb.on{background:var(--soft);border-color:var(--accent);color:var(--txt)}
 .fb em{font-style:normal;color:var(--mut);font-variant-numeric:tabular-nums}
 .count{color:var(--mut);font-size:12.5px;font-variant-numeric:tabular-nums}

 /* monitoring */
 .grp{padding:16px 0;border-top:1px solid var(--line)}
 .grp:last-child{padding-bottom:0}
 .grp h4{font-size:13px;font-weight:600;color:var(--txt2);margin-bottom:10px;display:flex;align-items:center;gap:8px}
 .grp h4 .svg{stroke:var(--ok)}
 .chips{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;min-height:32px;align-items:center}
 .chip{display:flex;align-items:center;gap:4px;background:var(--panel-h);border:1px solid var(--line2);
   padding:3px 4px 3px 11px;border-radius:8px;font-size:13px;font-weight:600;transition:border-color .18s;
   animation:pop .22s ease;word-break:break-all}
 .chip:hover{border-color:var(--accent)}
 .chip.addr{color:var(--accent-t)}
 .chip button{width:24px;height:24px;border-radius:6px;color:var(--mut);font-size:16px;line-height:1;transition:.15s}
 .chip button:hover{color:#fff;background:#ef4444}
 @keyframes pop{from{opacity:0;transform:scale(.9)}}
 .add{display:flex;gap:8px;max-width:400px}
 .btn{display:flex;align-items:center;gap:6px;background:var(--accent);color:#fff;padding:9px 14px;border-radius:8px;
   font-size:13px;font-weight:600;white-space:nowrap;transition:.18s}
 .btn:hover{background:var(--accent2)}
 .btn:active{transform:scale(.97)}
 .btn:disabled{opacity:.45;cursor:not-allowed;background:var(--accent)}
 .err{color:var(--red);font-size:12.5px;margin-top:8px}
 .ks{list-style:none}
 .ks li{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:11px 10px;margin:0 -10px;
   border-radius:8px;transition:background .15s}
 .ks li:hover{background:var(--panel-h)}
 .ks .ipn{font-size:13px;display:flex;align-items:center;gap:9px}
 .ks .r{display:flex;align-items:center;gap:11px;font-size:12px;color:var(--mut)}
 .ks .on{color:var(--red);font-weight:600}
 .note{color:var(--mut);font-size:12.5px;margin-top:14px;padding-top:14px;border-top:1px solid var(--line);line-height:1.55}

 /* models */
 .models{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-bottom:16px}
 .model{padding:22px;display:flex;flex-direction:column}
 .model .ic{width:42px;height:42px;border-radius:10px;margin-bottom:16px}
 .model h3{font-size:17px;letter-spacing:-.2px}
 .model .role{color:var(--accent-t);font-size:13px;font-weight:600;margin-top:4px}
 .model p{color:var(--txt2);font-size:13.5px;line-height:1.6;margin:14px 0 18px}
 .model h4{font-size:12.5px;color:var(--mut);font-weight:600;margin-bottom:9px}
 .model .chips{margin-bottom:20px;align-content:flex-start}
 .tag{display:flex;align-items:center;gap:8px;border:1px solid var(--line2);background:var(--panel-h);border-radius:8px;
   padding:6px 10px;font-size:12.5px;font-weight:600}
 .model dl{margin-top:auto;border-top:1px solid var(--line)}
 .model dl div,.drow{display:flex;justify-content:space-between;gap:16px;padding:11px 0;border-bottom:1px solid var(--line);font-size:13px}
 .model dl div:last-child{border:none;padding-bottom:0}
 .model dt,.drow .k{color:var(--mut);flex:0 0 auto}
 .model dd,.drow .v{font-weight:600;text-align:right;word-break:break-word;min-width:0}

 /* toasts + drawer */
 .toasts{position:fixed;top:76px;right:22px;z-index:50;display:flex;flex-direction:column;gap:10px}
 .toast{display:block;text-align:left;background:var(--panel);border:1px solid var(--line2);border-left:4px solid #ef4444;border-radius:11px;
   padding:12px 15px;box-shadow:0 18px 40px rgba(0,0,0,.3);width:280px;max-width:calc(100vw - 44px);animation:sl .3s ease;transition:background .18s}
 .toast:hover{background:var(--panel-h)}
 .toast .t1{font-weight:700;font-size:13px;display:flex;align-items:center;gap:8px}
 .toast .t2{color:var(--mut);font-size:12px;margin-top:5px}
 @keyframes sl{from{transform:translateX(120%);opacity:0}}
 .scrim{position:fixed;inset:0;background:rgba(5,9,18,.5);z-index:55;opacity:0;pointer-events:none;transition:opacity .25s}
 .scrim.open{opacity:1;pointer-events:auto}
 .drawer{position:fixed;top:0;right:0;height:100vh;width:380px;max-width:100vw;background:var(--panel);border-left:1px solid var(--line2);
   z-index:60;padding:24px;transform:translateX(100%);visibility:hidden;transition:transform .25s ease,visibility .25s;overflow:auto}
 .drawer.open{transform:none;visibility:visible;box-shadow:-20px 0 60px rgba(0,0,0,.35)}
 .drawer h2{font-size:18px;display:flex;align-items:center;gap:10px;padding-right:44px}
 .drawer .iconbtn{position:absolute;top:18px;right:20px;font-size:20px}

 @media(max-width:1240px){.status-pill{font-size:0;gap:0;padding:10px}.navlinks button{padding:0 10px}}
 @media(max-width:1060px){.kpis{grid-template-columns:repeat(2,1fr)}.row.r1,.row.r2,.models{grid-template-columns:minmax(0,1fr)}
   .nav{gap:14px;padding:0 16px}.brand .full{display:none}.brand .mark{display:block}}
 @media(max-width:820px){.navlinks button span{display:none}.clock{display:none}}
 @media(max-width:520px){.nav{gap:8px;padding:0 10px}.ctrls{gap:8px}.ntoggle .svg,.status-pill{display:none}.main{padding:18px 14px 36px}
   .kpis{gap:10px}.kpi{padding:14px}.fl .k{width:100%}.toasts{right:14px}}
 @media(prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important}}
</style></head><body>
<div id="root"></div>
<script type="text/babel">
const {useState,useEffect,useRef,useMemo} = React;
const {AreaChart,Area,BarChart,Bar,XAxis,YAxis,CartesianGrid,Tooltip,ResponsiveContainer,Cell} = Recharts;
const I={shield:"M12 3l7 3v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z",activity:"M22 12h-4l-3 9L9 3l-3 9H2",
 bell:"M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0",
 ban:"M4.9 4.9l14.2 14.2M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z",server:"M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01",
 alert:"M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17h.01",
 plus:"M12 5v14M5 12h14",sun:"M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
 moon:"M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z",cpu:"M4 4h16v16H4zM9 9h6v6H9zM9 1v3M15 1v3M9 20v3M15 20v3M1 9h3M1 15h3M20 9h3M20 15h3",
 search:"M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-5-5",
 net:"M9 3h6v5H9zM2 16h6v5H2zM16 16h6v5h-6zM12 8v4M5 16v-4h14v4",code:"M8 6l-6 6 6 6M16 6l6 6-6 6",
 wave:"M2 12h3l2-6 4 13 4-16 3 9h4"};
const Icon=({d,s=18})=>(<svg className="svg" aria-hidden="true" viewBox="0 0 24 24" style={{width:s,height:s}}><path d={d}/></svg>);
const ATK={port_scan:'#9a7b4f',syn_flood:'#c05d5d',ssh_brute:'#7d6bbf','SQL Injection':'#b85c8a',
 'XSS':'#c8954a','Command Injection':'#c0564e','Path Traversal':'#5f78b0','Web Brute Force':'#4c93a8','Unknown Anomaly':'#8f6fb0'};
const col=a=>ATK[a]||'#6b7689';
const aid=a=>a.ts+'|'+a.attack+'|'+a.ip;
const SEVS=['critical','high','medium'];
const VIEWS=[['dashboard','Tableau de bord',I.activity],['alerts','Alertes',I.alert],
 ['monitoring','Surveillance',I.server],['models','Modèles IA',I.cpu]];
const post=async(url,body)=>{const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(!r.ok)throw new Error(r.status);return r.json();};

/* ---------- shared pieces ---------- */
function Clock(){
 const [now,setNow]=useState(new Date());
 useEffect(()=>{const t=setInterval(()=>setNow(new Date()),1000);return()=>clearInterval(t)},[]);
 return <div className="clock">{now.toLocaleTimeString('fr-FR')}</div>;
}
function CountUp({value}){
 const [n,setN]=useState(0); const cur=useRef(0);
 useEffect(()=>{
  const from=cur.current,t0=performance.now(),D=650; let raf;
  const set=v=>{cur.current=v;setN(v)};
  if(from===value)return;
  if(matchMedia('(prefers-reduced-motion:reduce)').matches){set(value);return;}
  const step=t=>{const p=Math.max(0,Math.min(1,(t-t0)/D));set(Math.round(from+(value-from)*(1-Math.pow(1-p,3))));if(p<1)raf=requestAnimationFrame(step);};
  raf=requestAnimationFrame(step);
  const end=setTimeout(()=>set(value),D+80);   // rAF is paused in background tabs
  return()=>{cancelAnimationFrame(raf);clearTimeout(end)};
 },[value]);
 return <span key={value} className="bump">{n}</span>;
}
const Switch=({on,onChange,label,danger})=>(
 <span className={"sw"+(danger?" danger":"")}><input type="checkbox" role="switch" aria-label={label} checked={on}
   onChange={e=>onChange(e.target.checked)}/><span className="sl"></span></span>);
const Sev=({s})=><span className={"sev "+s}>{s}</span>;
const Kpi=({icon,label,value,note,cls})=>(
 <div className="kpi"><div className="top"><span className="lbl">{label}</span><span className="ic"><Icon d={icon} s={16}/></span></div>
  <div className="val"><CountUp value={value}/></div><div className={"delta "+(cls||'')}>{note}</div></div>);
const Tip=({active,payload,label})=>active&&payload&&payload.length?(
 <div className="tip"><div>{label}</div><b>{payload[0].value}</b> {payload[0].value>1?'menaces':'menace'}</div>):null;
const Head=({title,children})=><div className="vh"><h1>{title}</h1><p>{children}</p></div>;

function AlertTable({rows,onSelect,empty}){
 const now=Date.now()/1000;
 return(<div className="tw"><table>
  <thead><tr><th>Heure</th><th>Sévérité</th><th>Attaque</th><th>IP source</th><th>Port ciblé</th><th>Détail</th><th>Action</th></tr></thead>
  <tbody>{rows.length===0?<tr><td colSpan={7}><div className="empty">{empty}</div></td></tr>:
   rows.map(a=>(<tr className={"row-i"+(now-a.ts<4?" new":"")} key={aid(a)} tabIndex={0} onClick={()=>onSelect(a)}
     onKeyDown={e=>{if(e.key==='Enter')onSelect(a)}}>
    <td className="mono nw">{a.time}</td><td><Sev s={a.severity}/></td>
    <td><span className="atk"><i className="sq" style={{background:col(a.attack)}}></i>{a.attack}</span></td>
    <td className="ipm nw">{a.ip}</td><td className="portm nw">{a.port}</td>
    <td className="det">{a.detail}</td>
    <td className="nw"><span className="act"><span className="dotr red"></span>{a.action}</span></td></tr>))}
  </tbody></table></div>);
}

/* ---------- 1. dashboard ---------- */
function Dashboard({st,onSelect,go}){
 const al=st.alerts;
 // memoised on content, so the 1.5s poll does not restart the chart animations
 const tsKey=JSON.stringify(st.timeline||[]);
 const TS=useMemo(()=>JSON.parse(tsKey).map(d=>({t:d.t,Menaces:d.v})),[tsKey]);
 const btKey=JSON.stringify(Object.entries(al.reduce((m,a)=>{m[a.attack]=(m[a.attack]||0)+1;return m;},{})).sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0])));
 const byType=useMemo(()=>JSON.parse(btKey).map(([name,value])=>({name,value})),[btKey]);
 const crit=al.filter(a=>a.severity==='critical').length;
 const part=st.total>al.length?`sur les ${al.length} dernières alertes`:null;
 return(<div className="view">
  <Head title="Tableau de bord">Vue d'ensemble des menaces détectées en temps réel.</Head>
  <div className="kpis">
   <Kpi icon={I.alert} label="Alertes totales" value={st.total} note="depuis le démarrage du moteur"/>
   <Kpi icon={I.shield} label="Menaces critiques" value={crit} note={part||"sévérité critique"} cls={crit?"up":""}/>
   <Kpi icon={I.cpu} label="Types détectés" value={byType.length} note={part||"types d'attaque distincts"}/>
   <Kpi icon={I.ban} label="IP bloquées" value={st.blocked.length} note="mitigation automatique" cls="good"/>
  </div>
  <div className="row r1">
   <div className="panel"><div className="ph"><h3>Menaces dans le temps</h3></div>
    <div className="sub">Menaces par minute, 24 dernières minutes</div>
    <ResponsiveContainer width="100%" height={250}>
     <AreaChart data={TS} margin={{left:-18,right:12,top:6,bottom:4}}>
      <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
       <stop offset="0%" stopColor="#2f6bff" stopOpacity={0.38}/><stop offset="95%" stopColor="#2f6bff" stopOpacity={0.03}/></linearGradient></defs>
      <CartesianGrid stroke="var(--line)" vertical={false}/>
      <XAxis dataKey="t" stroke="var(--mut)" fontSize={11} minTickGap={28} tickLine={false} axisLine={false}/>
      <YAxis stroke="var(--mut)" fontSize={11} allowDecimals={false} width={38} tickLine={false} axisLine={false}/>
      <Tooltip content={<Tip/>} cursor={{stroke:'var(--mut)',strokeDasharray:'3 3'}}/>
      <Area type="monotone" dataKey="Menaces" stroke="#2f6bff" strokeWidth={2} fill="url(#g)" dot={false} activeDot={{r:4}} animationDuration={700}/>
     </AreaChart></ResponsiveContainer></div>
   <div className="panel"><div className="ph"><h3>Attaques par type</h3></div>
    <div className="sub">Répartition {part||"des alertes détectées"}</div>
    {byType.length===0?<div className="empty">Aucune attaque détectée.</div>:
    <ResponsiveContainer width="100%" height={250}>
     <BarChart data={byType} layout="vertical" margin={{left:8,right:22}}>
      <CartesianGrid stroke="var(--line)" horizontal={false}/>
      <XAxis type="number" stroke="var(--mut)" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false}/>
      <YAxis type="category" dataKey="name" stroke="var(--txt2)" fontSize={11} width={132} interval={0} tickLine={false} axisLine={false}/>
      <Tooltip content={<Tip/>} cursor={{fill:'var(--grid)'}}/>
      <Bar dataKey="value" radius={[0,4,4,0]} barSize={13} animationDuration={600}>{byType.map(e=><Cell key={e.name} fill={col(e.name)}/>)}</Bar>
     </BarChart></ResponsiveContainer>}</div>
  </div>
  <div className="panel"><div className="ph"><h3>Alertes récentes</h3><button className="link" onClick={()=>go('alerts')}>Voir toutes les alertes</button></div>
   <div className="sub">Cliquez sur une ligne pour les détails</div>
   <AlertTable rows={al.slice(0,8)} onSelect={onSelect} empty="En attente d'attaques…"/></div>
 </div>);
}

/* ---------- 2. alerts ---------- */
function Alerts({st,onSelect}){
 const [q,setQ]=useState(''); const [sev,setSev]=useState(null); const [type,setType]=useState(null);
 const al=st.alerts;
 const types=[...new Set([...al.map(a=>a.attack),...(type?[type]:[])])].sort();
 const s=q.trim().toLowerCase();
 const hit=al.filter(a=>!s||[a.time,a.severity,a.attack,a.ip,a.port,a.detail,a.action].some(v=>String(v).toLowerCase().includes(s)));
 const rows=hit.filter(a=>(!sev||a.severity===sev)&&(!type||a.attack===type));
 const nSev=x=>hit.filter(a=>a.severity===x&&(!type||a.attack===type)).length;
 const nType=x=>hit.filter(a=>a.attack===x&&(!sev||a.severity===sev)).length;
 const active=s||sev||type;
 return(<div className="view">
  <Head title="Journal des alertes">{st.total>al.length?`Les ${al.length} alertes les plus récentes, sur ${st.total} au total.`:"Toutes les alertes levées par le moteur de détection."}</Head>
  <div className="panel">
   <div className="filters">
    <div className="fl">
     <div className="search"><Icon d={I.search} s={15}/><input className="inp" aria-label="Rechercher une alerte" placeholder="Rechercher une IP, un port, un payload…" value={q} onChange={e=>setQ(e.target.value)}/></div>
     <span className="count" aria-live="polite">{rows.length} / {al.length} alertes</span>
     {active&&<button className="link" onClick={()=>{setQ('');setSev(null);setType(null)}}>Réinitialiser</button>}
    </div>
    <div className="fl"><span className="k">Sévérité</span>
     <button className={"fb"+(!sev?" on":"")} aria-pressed={!sev} onClick={()=>setSev(null)}>Toutes</button>
     {SEVS.map(x=><button key={x} className={"fb"+(sev===x?" on":"")} aria-pressed={sev===x} onClick={()=>setSev(sev===x?null:x)}><Sev s={x}/><em>{nSev(x)}</em></button>)}
    </div>
    <div className="fl"><span className="k">Type</span>
     <button className={"fb"+(!type?" on":"")} aria-pressed={!type} onClick={()=>setType(null)}>Tous</button>
     {types.map(x=><button key={x} className={"fb"+(type===x?" on":"")} aria-pressed={type===x} onClick={()=>setType(type===x?null:x)}><i className="sq" style={{background:col(x)}}></i>{x}<em>{nType(x)}</em></button>)}
    </div>
   </div>
   <AlertTable rows={rows} onSelect={onSelect} empty={al.length?"Aucune alerte ne correspond à ces filtres.":"En attente d'attaques…"}/>
  </div></div>);
}

/* ---------- 3. monitoring ---------- */
const okPort=v=>/^\d{1,5}$/.test(v)&&+v>=1&&+v<=65535;
const okAddr=v=>/^[A-Za-z0-9._:\/-]+$/.test(v);
function TargetGroup({kind,title,icon,items,placeholder,valid,error,empty,protect}){
 const [v,setV]=useState(''); const [err,setErr]=useState('');
 const add=async e=>{e.preventDefault();const x=v.trim();if(!x)return;
  if(!valid(x)){setErr(error);return;}
  if(items.includes(x)){setErr(`${x} est déjà dans la liste.`);return;}
  if(await protect(kind,x,true))setV('');};
 return(<div className="grp"><h4><Icon d={icon} s={16}/>{title}</h4>
  <div className="chips">{items.map(x=><span className={"chip mono "+kind} key={x}>{kind==='port'?':':''}{x}
    <button aria-label={"Retirer "+x} title="Retirer" onClick={()=>protect(kind,x,false)}>×</button></span>)}
   {items.length===0&&<span className="count">{empty}</span>}</div>
  <form className="add" onSubmit={add}><input className="inp mono" aria-label={title} placeholder={placeholder} value={v} onChange={e=>{setV(e.target.value);setErr('')}}/>
   <button className="btn" disabled={!v.trim()}><Icon d={I.plus} s={15}/>Protéger</button></form>
  {err&&<div className="err" role="alert">{err}</div>}</div>);
}
function Monitoring({st,banned,toggleBan,protect}){
 const pr=st.protected||{ports:[],addrs:[]};
 const ips=[...new Set([...st.blocked,...banned])].sort();
 return(<div className="view">
  <Head title="Surveillance">Choisissez les cibles à protéger et coupez l'accès aux attaquants.</Head>
  <div className="row r2">
   <div className="panel"><div className="ph"><h3>Surveillance active</h3><span className="count">{pr.ports.length+pr.addrs.length} cibles</span></div>
    <div className="sub">Ports et adresses inclus dans le périmètre de protection</div>
    <TargetGroup kind="port" title="Ports protégés" icon={I.server} items={pr.ports} placeholder="Port (ex : 3306)" valid={okPort}
      error="Entrez un port entre 1 et 65535." empty="Aucun port configuré." protect={protect}/>
    <TargetGroup kind="addr" title="Adresses protégées" icon={I.shield} items={pr.addrs} placeholder="Adresse (ex : 192.168.1.10)" valid={okAddr}
      error="Entrez une adresse IP ou un nom d'hôte valide." empty="Aucune adresse configurée." protect={protect}/>
   </div>
   <div className="panel"><div className="ph"><h3>Kill-switch</h3><span className="count">{banned.size} {banned.size>1?'bannies':'bannie'}</span></div>
    <div className="sub">Couper l'accès à un attaquant</div>
    {ips.length===0?<div className="empty">Aucune IP détectée.</div>:
    <ul className="ks">{ips.map(ip=>{const on=banned.has(ip);return(
     <li key={ip}><span className="ipn mono"><span className={"dotr"+(on?' red':'')}></span>{ip}</span>
      <span className="r"><span className={on?'on':''}>{on?'Accès coupé':'Accès autorisé'}</span><Switch danger on={on} label={"Bannir "+ip} onChange={v=>toggleBan(ip,v)}/></span></li>);})}</ul>}
    <div className="note">Une IP bannie reçoit une page 403 et ne voit plus l'application. Désactivez l'interrupteur pour rétablir l'accès.</div></div>
  </div></div>);
}

/* ---------- 4. models ---------- */
const MODELS=[
 {icon:I.net,name:"RandomForest",role:"Attaques réseau",types:["port_scan","syn_flood","ssh_brute"],
  text:"Observe le comportement de chaque IP source : nombre de ports visés, rythme des SYN, volume de paquets. Une forêt d'arbres de décision vote ensuite pour classer le trafic comme normal ou comme l'une des trois attaques apprises.",
  facts:[["Apprentissage","Supervisé, 200 arbres"],["Entrée","9 mesures par IP"],["Analyse","Fenêtres de 2 s"],["Seuil d'alerte","60 % de confiance"]]},
 {icon:I.code,name:"TF-IDF + Logistic Regression",role:"Attaques web",types:["SQL Injection","XSS","Command Injection","Path Traversal"],
  text:"Lit le contenu des requêtes HTTP. TF-IDF transforme chaque payload en fréquences de séquences de 1 à 3 caractères, puis la régression logistique reconnaît les motifs propres à chaque injection.",
  facts:[["Apprentissage","Supervisé, multi-classes"],["Entrée","Paramètres GET et POST"],["Analyse","Chaque requête"],["Seuil d'alerte","70 % de confiance"]]},
 {icon:I.wave,name:"Autoencoder",role:"Zero-day",types:["Unknown Anomaly"],
  text:"Apprend à reconstruire le trafic normal. Quand un flux se reconstruit mal, il s'écarte de ce que le modèle connaît : une anomalie est signalée, même si l'attaque n'a jamais été vue auparavant.",
  facts:[["Apprentissage","Non supervisé"],["Entrée","9 mesures par IP"],["Architecture","Couches 6 – 3 – 6"],["Seuil d'alerte","Erreur de reconstruction"]]}];
function Models(){
 return(<div className="view">
  <Head title="Modèles IA">Trois modèles complémentaires analysent le trafic : deux reconnaissent les attaques connues, le troisième repère l'inconnu.</Head>
  <div className="models">{MODELS.map(m=>(<div className="model" key={m.name}>
   <span className="ic"><Icon d={m.icon} s={21}/></span><h3>{m.name}</h3><div className="role">{m.role}</div><p>{m.text}</p>
   <h4>Détecte</h4><div className="chips">{m.types.map(t=><span className="tag" key={t}><i className="sq" style={{background:col(t)}}></i>{t}</span>)}</div>
   <dl>{m.facts.map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl></div>))}</div>
  <div className="panel"><h3>En complément : deux règles sans IA</h3>
   <div className="sub" style={{margin:'6px 0 0'}}>Web Brute Force : une alerte est levée dès 5 tentatives de connexion d'une même IP. Sondes courtes : un simple ' ou ;ls est trop bref pour le modèle web, une règle le signale.</div></div>
 </div>);
}

/* ---------- toasts + drawer ---------- */
function Toast({t,close,onSelect}){
 const c=useRef(close);c.current=close;
 useEffect(()=>{const x=setTimeout(()=>c.current(),5000);return()=>clearTimeout(x)},[]);
 if(t.msg)return <button className="toast" role="alert" onClick={close}><div className="t1">{t.msg}</div></button>;
 return(<button className="toast" style={{borderLeftColor:col(t.a.attack)}} onClick={()=>{onSelect(t.a);close()}}>
  <div className="t1"><Sev s={t.a.severity}/>{t.a.attack}</div>
  <div className="t2 mono">{t.a.ip} → {/^\d+$/.test(t.a.port)?':':''}{t.a.port}</div></button>);
}
function Drawer({a,open,close}){
 const btn=useRef();
 useEffect(()=>{if(!open)return;const back=document.activeElement;const k=e=>{if(e.key==='Escape')close()};
  addEventListener('keydown',k);const f=setTimeout(()=>btn.current&&btn.current.focus({preventScroll:true}),60);
  return()=>{removeEventListener('keydown',k);clearTimeout(f);if(back&&back.isConnected&&back.focus)back.focus({preventScroll:true})}},[open]);
 const R=({k,children,c})=><div className="drow"><span className="k">{k}</span><span className={"v "+(c||'')}>{children}</span></div>;
 return(<div><div className={"scrim"+(open?" open":"")} onClick={close}></div>
  <aside className={"drawer"+(open?" open":"")} role="dialog" aria-label="Détail de l'alerte" aria-hidden={!open}>{a&&<div>
   <button className="iconbtn" ref={btn} aria-label="Fermer" onClick={close}>×</button>
   <h2><i className="sq" style={{background:col(a.attack)}}></i>{a.attack}</h2>
   <div className="count" style={{margin:'4px 0 16px'}}>Détail de l'alerte</div>
   {R({k:"Sévérité",children:<Sev s={a.severity}/>})}{R({k:"Heure",children:a.time})}{R({k:"IP source",children:a.ip,c:"ipm"})}
   {R({k:"Port ciblé",children:a.port,c:"portm"})}{R({k:"Détail / payload",children:a.detail,c:"mono"})}{R({k:"Action",children:a.action})}</div>}
  </aside></div>);
}

/* ---------- app ---------- */
function App(){
 const [st,setSt]=useState({alerts:[],blocked:[],banned:[],total:0,timeline:[],protected:{ports:[],addrs:[]}});
 const [view,setView]=useState('dashboard');
 const [theme,setTheme]=useState('dark');
 const [online,setOnline]=useState(true);
 const [notif,setNotif]=useState(true);
 const [sel,setSel]=useState(null); const [open,setOpen]=useState(false);
 const [toasts,setToasts]=useState([]);
 const [pending,setPending]=useState({});   // optimistic overrides: ip -> true/false
 const timers=useRef({});
 const seen=useRef(new Set()); const first=useRef(true); const notifRef=useRef(true);
 const push=list=>setToasts(t=>[...list.map(x=>({id:Math.random(),...x})),...t].slice(0,4));
 useEffect(()=>{document.documentElement.setAttribute('data-theme',theme)},[theme]);
 useEffect(()=>{notifRef.current=notif},[notif]);
 useEffect(()=>{
  const tick=async()=>{try{
    const r=await fetch('/api/state'); if(!r.ok)throw new Error(r.status);
    const s=await r.json(); setSt(s); setOnline(true);
    const fresh=[]; s.alerts.forEach(a=>{const id=aid(a);
      if(!seen.current.has(id)){seen.current.add(id); if(!first.current)fresh.push({a});}});
    first.current=false;
    if(fresh.length&&notifRef.current)push(fresh);
  }catch(e){setOnline(false)}};
  tick(); const t=setInterval(tick,1500); return()=>clearInterval(t);
 },[]);

 const banned=new Set(st.banned||[]);
 Object.entries(pending).forEach(([ip,on])=>{on?banned.add(ip):banned.delete(ip);});
 const clear=ip=>setPending(p=>{const n={...p};delete n[ip];return n;});
 const toggleBan=async(ip,on)=>{
   clearTimeout(timers.current[ip]); setPending(p=>({...p,[ip]:on}));
   try{await post('/api/ban',{ip,on}); clearTimeout(timers.current[ip]); timers.current[ip]=setTimeout(()=>clear(ip),2000);}
   catch(e){clear(ip);push([{msg:`Échec : l'accès de ${ip} n'a pas été modifié.`}])}
 };
 const protect=async(kind,value,on)=>{
   try{const p=await post('/api/protect',{kind,value,on});setSt(s=>({...s,protected:p}));return true;}
   catch(e){push([{msg:"Échec : la cible n'a pas été modifiée."}]);return false;}
 };
 const select=a=>{setSel(a);setOpen(true)};
 const go=v=>{setView(v);setOpen(false);window.scrollTo(0,0)};

 return(<div>
  <header className="nav">
   <button className="brand" aria-label="Cyber 3asses, tableau de bord" onClick={()=>go('dashboard')}>
    <img className="full" src="/brand.png" alt=""/><img className="mark" src="/brand_mark.png" alt=""/></button>
   <nav className="navlinks">{VIEWS.map(([id,label,icon])=>(
     <button key={id} title={label} aria-label={label} className={view===id?'active':''} aria-current={view===id?'page':undefined} onClick={()=>go(id)}><Icon d={icon} s={16}/><span>{label}</span></button>))}</nav>
   <div className="sp"></div>
   <div className="ctrls">
    <div className={"status-pill"+(online?'':' off')} title={online?'Moteur en ligne':'Moteur hors ligne'}><span className="d"></span>{online?'Moteur en ligne':'Moteur hors ligne'}</div>
    <Clock/>
    <div className="ntoggle" title="Notifications"><Icon d={I.bell} s={15}/><Switch on={notif} label="Notifications" onChange={setNotif}/></div>
    <button className="iconbtn" aria-label={theme==='dark'?'Passer au thème clair':'Passer au thème sombre'} title="Changer de thème" onClick={()=>setTheme(theme==='dark'?'light':'dark')}><Icon d={theme==='dark'?I.sun:I.moon} s={17}/></button>
   </div>
  </header>
  <main className="main">
   {view==='dashboard'&&<Dashboard st={st} onSelect={select} go={go}/>}
   {view==='alerts'&&<Alerts st={st} onSelect={select}/>}
   {view==='monitoring'&&<Monitoring st={st} banned={banned} toggleBan={toggleBan} protect={protect}/>}
   {view==='models'&&<Models/>}
  </main>
  <div className="toasts">{toasts.map(t=><Toast key={t.id} t={t} onSelect={select} close={()=>setToasts(x=>x.filter(y=>y.id!==t.id))}/>)}</div>
  <Drawer a={sel} open={open} close={()=>setOpen(false)}/>
 </div>);
}
ReactDOM.createRoot(document.getElementById('root')).render(<App/>);
</script></body></html>"""
