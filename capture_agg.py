import sys, csv, os, signal, threading, time
from collections import defaultdict
from scapy.all import sniff, IP, TCP

if len(sys.argv) < 2:
    print("usage: sudo venv/bin/python capture_agg.py <label>")
    print("labels: normal | port_scan | syn_flood | ssh_brute")
    sys.exit(1)

LABEL = sys.argv[1]
OUT = "data_live.csv"
WINDOW = 2.0
FEATURES = ["n_ports", "n_syn", "n_ack", "n_packets", "n_bytes",
            "syn22", "syn80", "avg_size", "syn_per_port"]

def new_src():
    return {"ports": set(), "syn": 0, "ack": 0, "pkts": 0, "bytes": 0, "syn22": 0, "syn80": 0}

src_stats = defaultdict(new_src)
lock = threading.Lock()
written = [0]

def analyze(pkt):
    if IP in pkt and TCP in pkt:
        ip = pkt[IP]; tcp = pkt[TCP]
        if tcp.sport == 8000 or tcp.dport == 8000:
            return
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

def vec(s):
    nports = len(s["ports"]); syn = s["syn"]; pkts = s["pkts"]; byt = s["bytes"]
    return [nports, syn, s["ack"], pkts, byt, s["syn22"], s["syn80"],
            (byt / pkts if pkts else 0.0), (syn / nports if nports else 0.0)]

def flusher():
    global src_stats
    new = not os.path.exists(OUT)
    fh = open(OUT, "a", newline="")
    w = csv.writer(fh)
    if new:
        w.writerow(FEATURES + ["Label"])
    while True:
        time.sleep(WINDOW)
        with lock:
            snap = src_stats
            src_stats = defaultdict(new_src)
        for src, s in snap.items():
            if s["pkts"] > 0:
                w.writerow(vec(s) + [LABEL]); written[0] += 1
        fh.flush()
        print(f"\rwindows captured for '{LABEL}': {written[0]}", end="", flush=True)

def stop(*_):
    print(f"\nDone. {written[0]} rows labeled '{LABEL}' saved to {OUT}")
    sys.exit(0)

signal.signal(signal.SIGINT, stop)
threading.Thread(target=flusher, daemon=True).start()
print(f"Capturing '{LABEL}' per 2s window — run the attack in a loop, then Ctrl+C.")
sniff(iface="lo", filter="tcp", prn=analyze, store=False)