from scapy.all import sniff

def show(pkt):
    print(pkt.summary())

print("SENTRY is listening... (Ctrl+C to stop)")
sniff(iface="lo", prn=show, store=False)
