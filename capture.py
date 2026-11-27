import sys, signal, csv, os
from scapy.all import sniff, IP, TCP

if len(sys.argv) < 2:
    print("usage: sudo venv/bin/python capture.py <label>")
    print("labels: normal | port_scan | syn_flood | ssh_brute")
    sys.exit(1)

LABEL = sys.argv[1]
OUT = "data_live.csv"
flows = {}

FEATURES = ["Flow Duration","Total Fwd Packets","Total Backward Packets",
    "Total Length of Fwd Packets","Total Length of Bwd Packets","Flow Bytes/s",
    "Flow Packets/s","Fwd Packets/s","Bwd Packets/s","SYN Flag Count",
    "ACK Flag Count","PSH Flag Count","Average Packet Size"]

def canon(a_ip, a_pt, b_ip, b_pt):
    return tuple(sorted([(a_ip, a_pt), (b_ip, b_pt)]))

def analyze(pkt):
    if IP in pkt and TCP in pkt:
        ip = pkt[IP]; tcp = pkt[TCP]
        key = canon(ip.src, tcp.sport, ip.dst, tcp.dport)
        now = float(pkt.time); fl = str(tcp.flags); length = len(pkt)
        f = flows.get(key)
        if f is None:
            f = flows[key] = {"init": (ip.src, tcp.sport), "first": now, "last": now,
                              "fp": 0, "bp": 0, "fb": 0, "bb": 0, "syn": 0, "ack": 0, "psh": 0}
        f["last"] = now
        if (ip.src, tcp.sport) == f["init"]:
            f["fp"] += 1; f["fb"] += length
        else:
            f["bp"] += 1; f["bb"] += length
        if "S" in fl: f["syn"] += 1
        if "A" in fl: f["ack"] += 1
        if "P" in fl: f["psh"] += 1

def features_of(f):
    dur = (f["last"] - f["first"]) * 1e6; dur_s = dur / 1e6
    tp = f["fp"] + f["bp"]; tb = f["fb"] + f["bb"]
    r = lambda x: x / dur_s if dur_s > 0 else 0.0
    return [dur, f["fp"], f["bp"], f["fb"], f["bb"], r(tb), r(tp), r(f["fp"]), r(f["bp"]),
            f["syn"], f["ack"], f["psh"], (tb / tp if tp > 0 else 0.0)]

def save(*_):
    new = not os.path.exists(OUT)
    with open(OUT, "a", newline="") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(FEATURES + ["Label"])
        for f in flows.values():
            w.writerow(features_of(f) + [LABEL])
    print(f"\nSaved {len(flows)} flows labeled '{LABEL}' to {OUT}")
    sys.exit(0)

signal.signal(signal.SIGINT, save)
print(f"Capturing as '{LABEL}' — do the activity now, then press Ctrl+C to save.")
sniff(iface="lo", filter="tcp", prn=analyze, store=False)