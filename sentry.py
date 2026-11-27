from scapy.all import sniff, IP, TCP
from collections import defaultdict
import threading, time, subprocess, ipaddress

WINDOW = 2.0
PORT_SCAN_THRESHOLD = 15

ports_seen = defaultdict(set)
blocked = set()
lock = threading.Lock()

def block(ip):
    if ip in blocked:
        return
    blocked.add(ip)
    if ipaddress.ip_address(ip).is_loopback:
        print(f"[IPS] would block {ip} (loopback — skipped for safety)")
        return
    subprocess.run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"])
    print(f"[IPS] BLOCKED {ip} with iptables")

def analyze(pkt):
    if IP in pkt and TCP in pkt:
        with lock:
            ports_seen[pkt[IP].src].add(pkt[TCP].dport)

def checker():
    global ports_seen
    while True:
        time.sleep(WINDOW)
        with lock:
            snapshot = ports_seen
            ports_seen = defaultdict(set)
        for ip, ports in snapshot.items():
            if len(ports) >= PORT_SCAN_THRESHOLD:
                print(f"[ALERT] Port scan from {ip} — {len(ports)} ports in {WINDOW:.0f}s")
                block(ip)

print("SENTRY is watching for port scans... (Ctrl+C to stop)")
threading.Thread(target=checker, daemon=True).start()
sniff(iface="lo", filter="tcp", prn=analyze, store=False)
