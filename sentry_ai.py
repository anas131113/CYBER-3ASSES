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
WEB_TARGET_PORTS = {80, 8080, 5000}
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


@app.get("/api/state")
def state():
    return {"alerts": alerts[-80:][::-1], "blocked": sorted(blocked),
            "banned": sorted(banned), "total": len(alerts)}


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
   --bg:#060a18;--panel:#0e1430;--panel2:#141c3d;--line:#1e2a52;--txt:#e8ecf7;--mut:#8b97bd;
   --brand:#4f7cff;--cyan:#22d3ee;--glow:0 0 0 1px rgba(79,124,255,.25),0 18px 50px rgba(5,10,30,.6);
   --bggrad:radial-gradient(1100px 600px at 85% -10%,rgba(79,124,255,.16),transparent 60%),
            radial-gradient(800px 460px at 5% 110%,rgba(34,211,238,.12),transparent 55%);
   --cardgrad:linear-gradient(160deg,#101733,#0b1026);}
 :root[data-theme="light"]{
   --bg:#f4f6fc;--panel:#ffffff;--panel2:#f8fafc;--line:#e4e9f2;--txt:#0f1734;--mut:#64708f;
   --brand:#3b63ff;--cyan:#0891b2;--glow:0 1px 2px rgba(16,24,52,.06),0 12px 30px rgba(16,24,52,.08);
   --bggrad:radial-gradient(1000px 560px at 90% -10%,rgba(59,99,255,.07),transparent 60%);
   --cardgrad:linear-gradient(160deg,#ffffff,#f7f9ff);}
 body{font-family:Inter,system-ui,sans-serif;background:var(--bggrad),var(--bg);color:var(--txt);min-height:100vh}
 .top{display:flex;align-items:center;justify-content:space-between;padding:16px 30px;
      border-bottom:1px solid var(--line);background:var(--panel);position:sticky;top:0;z-index:20}
 .brand{font-weight:800;font-size:20px;letter-spacing:-.5px;display:flex;align-items:center;gap:10px}
 .brand .dot{width:10px;height:10px;border-radius:50%;background:#22c55e;box-shadow:0 0 12px #22c55e;animation:p 1.6s infinite}
 @keyframes p{0%,100%{opacity:1}50%{opacity:.35}}
 .brand b{background:linear-gradient(135deg,var(--brand),var(--cyan));-webkit-background-clip:text;background-clip:text;color:transparent}
 .top .right{display:flex;align-items:center;gap:16px;font-size:13px;color:var(--mut)}
 .pill{display:flex;align-items:center;gap:7px;border:1px solid var(--line);padding:7px 13px;border-radius:999px;font-weight:600}
 .pill .g{width:8px;height:8px;border-radius:50%;background:#22c55e;box-shadow:0 0 8px #22c55e}
 .clock{font-variant-numeric:tabular-nums;font-weight:600;color:var(--txt)}
 .tgl{cursor:pointer;border:1px solid var(--line);background:var(--panel2);color:var(--txt);
      width:40px;height:40px;border-radius:12px;font-size:17px;display:grid;place-items:center}
 .main{padding:26px 30px;max-width:1400px;margin:0 auto}
 .kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:18px;margin-bottom:22px}
 .kpi{background:var(--cardgrad);border:1px solid var(--line);border-radius:18px;padding:20px;box-shadow:var(--glow);position:relative;overflow:hidden}
 .kpi:before{content:"";position:absolute;right:-20px;top:-20px;width:90px;height:90px;border-radius:50%;
             background:radial-gradient(circle,rgba(79,124,255,.25),transparent 70%)}
 .kpi .lbl{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.6px;font-weight:600}
 .kpi .val{font-size:34px;font-weight:800;margin-top:8px;letter-spacing:-1px}
 .kpi .val.cyan{color:var(--cyan)}.kpi .val.red{color:#f87171}.kpi .val.amber{color:#fbbf24}
 .kpi .sub{color:var(--mut);font-size:12px;margin-top:4px}
 .charts{display:grid;grid-template-columns:1.4fr 1fr 1.4fr;gap:18px;margin-bottom:22px}
 .panel{background:var(--cardgrad);border:1px solid var(--line);border-radius:18px;padding:20px;box-shadow:var(--glow)}
 .panel h3{font-size:14px;font-weight:700;margin-bottom:4px}
 .panel .ph{color:var(--mut);font-size:12px;margin-bottom:14px}
 .bottom{display:grid;grid-template-columns:2.4fr 1fr;gap:18px}
 table{width:100%;border-collapse:collapse;font-size:13.5px}
 th{text-align:left;padding:10px 10px;color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.5px;border-bottom:1px solid var(--line)}
 td{padding:11px 10px;border-bottom:1px solid var(--line)}
 tr.row{cursor:pointer;transition:background .12s}
 tr.row:hover{background:rgba(79,124,255,.08)}
 .badge{color:#fff;padding:3px 10px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap}
 .ip{font-family:ui-monospace,monospace;color:var(--cyan)}
 .port{font-family:ui-monospace,monospace;font-weight:600}
 .sev{font-size:10.5px;font-weight:700;padding:2px 8px;border-radius:6px;text-transform:uppercase;letter-spacing:.4px}
 .sev.critical{background:rgba(239,68,68,.16);color:#f87171;border:1px solid rgba(239,68,68,.4)}
 .sev.high{background:rgba(251,146,60,.16);color:#fb923c;border:1px solid rgba(251,146,60,.4)}
 .sev.medium{background:rgba(250,204,21,.14);color:#facc15;border:1px solid rgba(250,204,21,.35)}
 .act{font-size:11px;color:var(--mut);background:var(--panel2);border:1px solid var(--line);padding:3px 9px;border-radius:999px;white-space:nowrap}
 .blk{list-style:none;display:flex;flex-direction:column;gap:9px;margin-top:4px}
 .blk li{font-family:ui-monospace,monospace;font-size:13px;color:#fca5a5;background:rgba(239,68,68,.08);
         border:1px solid rgba(239,68,68,.2);padding:9px 12px;border-radius:10px;
         display:flex;align-items:center;justify-content:space-between;gap:8px}
 .blk li.ban-on{background:rgba(239,68,68,.2);border-color:rgba(239,68,68,.6);color:#fff;font-weight:600}
 .banadd{display:flex;gap:8px;margin:2px 0 14px}
 .banadd input{flex:1;padding:9px 12px;background:var(--bg);border:1px solid var(--line);border-radius:10px;
         color:var(--txt);font-size:13px;font-family:ui-monospace,monospace}
 .banadd input:focus{outline:none;border-color:var(--brand)}
 .banbtn{background:#ef4444;color:#fff;border:none;padding:9px 14px;border-radius:10px;font-weight:600;
         font-size:13px;cursor:pointer;font-family:inherit}
 .banbtn:hover{background:#dc2626}
 .banhint{color:var(--mut);font-size:11.5px;margin-top:12px;line-height:1.5}
 .switch{position:relative;display:inline-block;width:40px;height:22px;flex:0 0 auto}
 .switch input{opacity:0;width:0;height:0}
 .slider{position:absolute;inset:0;background:var(--line);border-radius:999px;transition:.2s;cursor:pointer}
 .slider:before{content:"";position:absolute;height:16px;width:16px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.2s}
 .switch input:checked+.slider{background:#ef4444}
 .switch input:checked+.slider:before{transform:translateX(18px)}
 .empty{color:var(--mut);font-size:13px;padding:20px;text-align:center}
 .toasts{position:fixed;top:78px;right:22px;z-index:50;display:flex;flex-direction:column;gap:10px}
 .toast{background:var(--panel);border:1px solid var(--line);border-left:4px solid #f87171;border-radius:12px;
        padding:12px 16px;box-shadow:0 18px 40px rgba(0,0,0,.4);min-width:260px;animation:slide .3s ease}
 .toast .t1{font-weight:700;font-size:13.5px;display:flex;align-items:center;gap:8px}
 .toast .t2{color:var(--mut);font-size:12px;margin-top:3px;font-family:ui-monospace,monospace}
 @keyframes slide{from{transform:translateX(120%);opacity:0}to{transform:translateX(0);opacity:1}}
 .drawer{position:fixed;top:0;right:0;height:100vh;width:380px;background:var(--panel);border-left:1px solid var(--line);
         box-shadow:-20px 0 60px rgba(0,0,0,.4);z-index:60;padding:26px;transform:translateX(100%);transition:.25s;overflow:auto}
 .drawer.open{transform:translateX(0)}
 .drawer h2{font-size:18px;margin-bottom:2px}.drawer .x{position:absolute;top:20px;right:22px;cursor:pointer;color:var(--mut);font-size:22px}
 .drow{display:flex;justify-content:space-between;padding:13px 0;border-bottom:1px solid var(--line);font-size:14px}
 .drow .k{color:var(--mut)}.drow .v{font-weight:600;text-align:right;max-width:220px;word-break:break-word}
 @media(max-width:1100px){.kpis{grid-template-columns:repeat(2,1fr)}.charts{grid-template-columns:1fr}.bottom{grid-template-columns:1fr}}
</style></head><body>
<div id="root"></div>
<script type="text/babel">
const {useState,useEffect,useRef} = React;
const {BarChart,Bar,PieChart,Pie,Cell,XAxis,YAxis,Tooltip,ResponsiveContainer,LabelList} = Recharts;

const COLORS = {port_scan:'#b45309',syn_flood:'#ef4444',ssh_brute:'#8b5cf6','SQL Injection':'#ec4899',
 'Web Brute Force':'#06b6d4','Unknown Anomaly':'#d946ef','XSS':'#f59e0b','Command Injection':'#f43f5e','Path Traversal':'#6366f1'};
const col = a => COLORS[a] || '#64748b';

function App(){
 const [st,setSt] = useState({alerts:[],blocked:[],banned:[],total:0});
 const [banip,setBanip] = useState('');
 const [theme,setTheme] = useState('dark');
 const [now,setNow] = useState(new Date());
 const [sel,setSel] = useState(null);
 const [toasts,setToasts] = useState([]);
 const seen = useRef(new Set());
 const first = useRef(true);

 useEffect(()=>{document.documentElement.setAttribute('data-theme',theme);},[theme]);
 useEffect(()=>{const t=setInterval(()=>setNow(new Date()),1000);return()=>clearInterval(t);},[]);

 useEffect(()=>{
  const tick=async()=>{
   try{
    const s=await(await fetch('/api/state')).json();
    setSt(s);
    const fresh=[];
    s.alerts.forEach(a=>{const id=a.ts+'|'+a.attack+'|'+a.ip;
      if(!seen.current.has(id)){seen.current.add(id);if(!first.current)fresh.push(a);}});
    first.current=false;
    if(fresh.length){
     setToasts(t=>[...fresh.map(a=>({id:a.ts+Math.random(),a})),...t].slice(0,4));
     fresh.forEach(a=>{const id=a.ts+Math.random();
       setTimeout(()=>setToasts(t=>t.filter(x=>x.id!==id)),100);});
    }
   }catch(e){}
  };
  tick();const t=setInterval(tick,1500);return()=>clearInterval(t);
 },[]);

 // auto-remove toasts after 4.5s
 useEffect(()=>{if(!toasts.length)return;const t=setTimeout(()=>setToasts(x=>x.slice(0,-1)),4500);return()=>clearTimeout(t);},[toasts]);

 const banned = new Set(st.banned||[]);
 const toggleBan = async (ip,on)=>{
   try{await fetch('/api/ban',{method:'POST',headers:{'Content-Type':'application/json'},
     body:JSON.stringify({ip,on})});}catch(e){}
 };

 const al=st.alerts;
 const byType=Object.entries(al.reduce((m,a)=>{m[a.attack]=(m[a.attack]||0)+1;return m;},{}))
   .map(([name,value])=>({name,value})).sort((a,b)=>b.value-a.value);
 const byPort=Object.entries(al.reduce((m,a)=>{const p=a.port||'—';m[p]=(m[p]||0)+1;return m;},{}))
   .map(([name,value])=>({name,value})).sort((a,b)=>b.value-a.value).slice(0,6);
 const crit=al.filter(a=>a.severity==='critical').length;
 const types=byType.length;
 const last=al[0];

 const kpi=(lbl,val,cls,sub)=>(
  <div className="kpi"><div className="lbl">{lbl}</div>
   <div className={"val "+(cls||"")}>{val}</div><div className="sub">{sub}</div></div>);

 const tip=({active,payload})=>active&&payload&&payload.length?
  <div style={{background:'var(--panel)',border:'1px solid var(--line)',borderRadius:10,padding:'8px 12px',fontSize:13,boxShadow:'0 10px 30px rgba(0,0,0,.4)'}}>
   <b>{payload[0].payload.name}</b> : {payload[0].value}</div>:null;

 return (<div>
  <div className="top">
   <div className="brand"><span className="dot"></span>CYBER <b>3ASSES</b>
     <span style={{fontSize:12,color:'var(--mut)',fontWeight:500,marginLeft:4}}>· SOC temps réel</span></div>
   <div className="right">
     <div className="pill"><span className="g"></span>ENGINE: ONLINE</div>
     <div className="clock">{now.toLocaleTimeString('fr-FR')}</div>
     <div className="tgl" onClick={()=>setTheme(theme==='dark'?'light':'dark')}>{theme==='dark'?'☀️':'🌙'}</div>
   </div>
  </div>

  <div className="main">
   <div className="kpis">
    {kpi("Alertes totales",st.total,"","depuis le démarrage")}
    {kpi("Menaces critiques",crit,"red","sévérité élevée")}
    {kpi("Types d'attaques",types,"cyan","catégories distinctes")}
    {kpi("IP bloquées",st.blocked.length,"amber","auto-mitigation")}
   </div>

   <div className="charts">
    <div className="panel"><h3>Attaques par type</h3><div className="ph">répartition des alertes détectées</div>
     <ResponsiveContainer width="100%" height={240}>
      <BarChart data={byType} layout="vertical" margin={{left:10,right:30}}>
       <XAxis type="number" stroke="var(--mut)" fontSize={11} allowDecimals={false}/>
       <YAxis type="category" dataKey="name" stroke="var(--mut)" fontSize={11} width={120}/>
       <Tooltip content={tip} cursor={{fill:'rgba(127,127,127,.08)'}}/>
       <Bar dataKey="value" radius={[0,6,6,0]}>
        {byType.map((e,i)=><Cell key={i} fill={col(e.name)}/>)}
        <LabelList dataKey="value" position="right" fill="var(--txt)" fontSize={12}/>
       </Bar>
      </BarChart></ResponsiveContainer></div>

    <div className="panel"><h3>Distribution</h3><div className="ph">part de chaque menace</div>
     <ResponsiveContainer width="100%" height={240}>
      <PieChart><Tooltip content={tip}/>
       <Pie data={byType} dataKey="value" nameKey="name" cx="50%" cy="50%" innerRadius={55} outerRadius={85} paddingAngle={3}>
        {byType.map((e,i)=><Cell key={i} fill={col(e.name)} stroke="var(--panel)" strokeWidth={2}/>)}
       </Pie></PieChart></ResponsiveContainer>
     <div style={{textAlign:'center',color:'var(--mut)',fontSize:12,marginTop:-150,marginBottom:138,pointerEvents:'none'}}>
       <div style={{fontSize:26,fontWeight:800,color:'var(--txt)'}}>{al.length}</div>alertes</div></div>

    <div className="panel"><h3>Ports les plus ciblés</h3><div className="ph">destinations des attaques</div>
     <ResponsiveContainer width="100%" height={240}>
      <BarChart data={byPort} margin={{left:-10,right:10}}>
       <XAxis dataKey="name" stroke="var(--mut)" fontSize={11} interval={0} angle={-15} textAnchor="end" height={50}/>
       <YAxis stroke="var(--mut)" fontSize={11} allowDecimals={false}/>
       <Tooltip content={tip} cursor={{fill:'rgba(127,127,127,.08)'}}/>
       <Bar dataKey="value" fill="var(--cyan)" radius={[6,6,0,0]}>
        <LabelList dataKey="value" position="top" fill="var(--txt)" fontSize={12}/>
       </Bar></BarChart></ResponsiveContainer></div>
   </div>

   <div className="bottom">
    <div className="panel"><h3>Journal des alertes IA</h3><div className="ph">cliquez une ligne pour les détails</div>
     <table><thead><tr><th>Heure</th><th>Sévérité</th><th>Attaque</th><th>IP source</th><th>Port</th><th>Détail</th><th>Action</th></tr></thead>
      <tbody>{al.length===0?<tr><td colSpan={7}><div className="empty">En attente d'attaques… lancez un script.</div></td></tr>:
       al.map((a,i)=>(<tr className="row" key={i} onClick={()=>setSel(a)}>
        <td style={{color:'var(--mut)',fontFamily:'ui-monospace'}}>{a.time}</td>
        <td><span className={"sev "+a.severity}>{a.severity}</span></td>
        <td><span className="badge" style={{background:col(a.attack)}}>{a.attack}</span></td>
        <td className="ip">{a.ip}</td>
        <td className="port">{a.port}</td>
        <td style={{color:'var(--mut)',maxWidth:240,overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}}>{a.detail}</td>
        <td><span className="act">{a.action}</span></td></tr>))}
      </tbody></table></div>

    <div className="panel"><h3>IP bloquées · kill-switch</h3><div className="ph">cochez pour servir un 403 à l'attaquant</div>
     <div className="banadd">
       <input value={banip} onChange={e=>setBanip(e.target.value)} placeholder="Bannir une IP (ex: 127.0.0.1)"/>
       <button className="banbtn" onClick={()=>{if(banip.trim()){toggleBan(banip.trim(),true);setBanip('');}}}>Bannir</button>
     </div>
     {st.blocked.length===0&&banned.size===0?<div className="empty">Aucune IP détectée.</div>:
      <ul className="blk">{[...new Set([...st.blocked,...(st.banned||[])])].map((ip,i)=>{
        const on=banned.has(ip);
        return (<li key={i} className={on?"ban-on":""}>
          <span>{on?"🚫":"⛔"} {ip}</span>
          <label className="switch" title={on?"Débloquer":"Bloquer (403)"}>
            <input type="checkbox" checked={on} onChange={e=>toggleBan(ip,e.target.checked)}/>
            <span className="slider"></span></label>
        </li>);})}</ul>}
     {banned.size>0&&<div className="banhint">🚫 = accès refusé (403). L'attaquant ne voit plus NovaBank.</div>}
    </div>
   </div>
  </div>

  <div className="toasts">{toasts.map(t=>(
   <div className="toast" key={t.id} style={{borderLeftColor:col(t.a.attack)}}>
    <div className="t1">🚨 {t.a.attack} <span className={"sev "+t.a.severity} style={{marginLeft:4}}>{t.a.severity}</span></div>
    <div className="t2">{t.a.ip} → :{t.a.port}</div></div>))}</div>

  <div className={"drawer"+(sel?" open":"")}>
   {sel&&<div><span className="x" onClick={()=>setSel(null)}>×</span>
    <h2>{sel.attack}</h2><div style={{color:'var(--mut)',fontSize:13,marginBottom:18}}>Détail de l'alerte</div>
    <div className="drow"><span className="k">Sévérité</span><span className="v"><span className={"sev "+sel.severity}>{sel.severity}</span></span></div>
    <div className="drow"><span className="k">Heure</span><span className="v">{sel.time}</span></div>
    <div className="drow"><span className="k">IP source</span><span className="v ip">{sel.ip}</span></div>
    <div className="drow"><span className="k">Port ciblé</span><span className="v">{sel.port}</span></div>
    <div className="drow"><span className="k">Détail / payload</span><span className="v">{sel.detail}</span></div>
    <div className="drow"><span className="k">Action</span><span className="v">{sel.action}</span></div>
   </div>}
  </div>
 </div>);
}
ReactDOM.createRoot(document.getElementById('root')).render(<App/>);
</script></body></html>"""
