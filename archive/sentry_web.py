from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from scapy.all import sniff, IP, TCP
from collections import defaultdict
import threading, time, subprocess, ipaddress, datetime

WINDOW = 2.0
PORT_SCAN_THRESHOLD = 15
SYN_FLOOD_THRESHOLD = 100
SSH_BRUTE_THRESHOLD = 5

def new_stat():
    return {"ports": set(), "syn": 0, "ack": 0, "ssh": 0}

stats = defaultdict(new_stat)
ssh_total = defaultdict(int)   # SSH attempts in the current brute session
ssh_fired = set()              # IPs already alerted for this session
blocked = set()
alerts = []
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
    action = block(ip)
    alerts.append({
        "time": datetime.datetime.now().strftime("%H:%M:%S"),
        "ip": ip, "attack": attack, "detail": detail, "action": action,
    })

def analyze(pkt):
    if IP in pkt and TCP in pkt:
        flags = str(pkt[TCP].flags)
        is_syn = ("S" in flags and "A" not in flags)
        dport = pkt[TCP].dport
        with lock:
            s = stats[pkt[IP].src]
            if is_syn:
                s["ports"].add(dport)
                s["syn"] += 1
                if dport == 22:
                    s["ssh"] += 1
            if "A" in flags:
                s["ack"] += 1

def checker():
    global stats
    while True:
        time.sleep(WINDOW)
        with lock:
            snap = stats
            stats = defaultdict(new_stat)
        for ip, s in snap.items():
            nports = len(s["ports"])
            if nports >= PORT_SCAN_THRESHOLD:
                raise_alert(ip, "Port Scan", f"{nports} ports in {int(WINDOW)}s")
            elif s["syn"] >= SYN_FLOOD_THRESHOLD and nports <= 5:
                raise_alert(ip, "SYN Flood", f"{s['syn']} SYN in {int(WINDOW)}s")
        active = {ip: s["ssh"] for ip, s in snap.items() if s["ssh"] > 0}
        for ip, n in active.items():
            ssh_total[ip] += n
            if ssh_total[ip] >= SSH_BRUTE_THRESHOLD and ip not in ssh_fired:
                raise_alert(ip, "SSH Brute Force", f"{ssh_total[ip]} SSH attempts")
                ssh_fired.add(ip)
        for ip in list(ssh_total):
            if ip not in active:
                ssh_total[ip] = 0
                ssh_fired.discard(ip)

threading.Thread(target=checker, daemon=True).start()
threading.Thread(target=lambda: sniff(iface="lo", filter="tcp", prn=analyze, store=False), daemon=True).start()

@app.get("/api/state")
def state():
    return {"alerts": alerts[-50:][::-1], "blocked": sorted(blocked), "total": len(alerts)}

@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE

PAGE = """
<!doctype html><html><head><meta charset="utf-8"><title>SENTRY SOC</title>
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
 .badge{background:#7f1d1d;color:#fecaca;padding:3px 9px;border-radius:999px;font-size:12px}
 .badge.syn{background:#78350f;color:#fde68a}
 .badge.ssh{background:#4c1d95;color:#ddd6fe}
 .ok{background:#1e3a8a;color:#bfdbfe}
 .big{font-size:34px;font-weight:700;color:#3b82f6}
 .blocked li{font-family:monospace;color:#fca5a5;padding:4px 0;list-style:none}
</style></head><body>
<header><h1>SENTRY <span>SOC</span></h1><div class="sub">Mini-SOC intelligent · détection et blocage en temps réel</div></header>
<div class="wrap">
 <div class="card" style="max-width:220px;flex:0"><h2>Alertes totales</h2><div class="big" id="total">0</div></div>
 <div class="card"><h2>Alertes en direct</h2>
  <table><thead><tr><th>Heure</th><th>Attaque</th><th>IP source</th><th>Détail</th><th>Action</th></tr></thead>
  <tbody id="rows"></tbody></table></div>
 <div class="card" style="max-width:260px;flex:0"><h2>IP bloquées</h2><ul class="blocked" id="blocked"></ul></div>
</div>
<script>
function badgeClass(a){
  if(a==='SYN Flood') return 'badge syn';
  if(a==='SSH Brute Force') return 'badge ssh';
  return 'badge';
}
async function tick(){
 const s = await (await fetch('/api/state')).json();
 document.getElementById('total').textContent = s.total;
 document.getElementById('rows').innerHTML = s.alerts.map(a=>
   `<tr><td>${a.time}</td><td><span class="${badgeClass(a.attack)}">${a.attack}</span></td>
    <td class="ip">${a.ip}</td><td>${a.detail}</td><td><span class="badge ok">${a.action}</span></td></tr>`).join('');
 document.getElementById('blocked').innerHTML = s.blocked.map(ip=>`<li>⛔ ${ip}</li>`).join('') || '<li style="color:#5b667d">aucune</li>';
}
setInterval(tick, 1500); tick();
</script></body></html>
"""