from scapy.all import sniff, TCP, Raw

def show(pkt):
    if Raw in pkt and TCP in pkt:
        data = pkt[Raw].load.decode("utf-8", "ignore")
        if data.startswith("GET ") or data.startswith("POST "):
            print(data.split("\r\n")[0])   # the request line

print("Watching HTTP requests on port 8080... (Ctrl+C to stop)")
sniff(iface="lo", filter="tcp port 8080", prn=show, store=False)