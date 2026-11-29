"""
NovaBank — intentionally vulnerable fintech demo app (TARGET).
For the Cyber 3asses IDPS project. Runs on port 5000.

VULNERABILITIES (on purpose, for the AI engine to detect):
  - /login       : SQL injection (string-concatenated query)
  - /dashboard   : SQL injection in search + reflected XSS on ?q=
DO NOT deploy this anywhere real.
"""
from flask import Flask, request, redirect, make_response
import sqlite3, os, time, urllib.request, json

app = Flask(__name__)
DB = "target.db"
SENTRY_URL = "http://127.0.0.1:8000/api/banned"   # engine's ban list

_ban_cache = {"ips": set(), "t": 0.0}


def banned_ips():
    """Fetch the ban list from SENTRY, cached 1s so we don't hammer it."""
    now = time.time()
    if now - _ban_cache["t"] < 1.0:
        return _ban_cache["ips"]
    try:
        with urllib.request.urlopen(SENTRY_URL, timeout=0.5) as r:
            data = json.loads(r.read().decode())
            _ban_cache["ips"] = set(data.get("banned", []))
    except Exception:
        pass  # SENTRY down? fail open — don't break the app
    _ban_cache["t"] = now
    return _ban_cache["ips"]


DENIED = """<!doctype html><html lang="fr"><head><meta charset="utf-8">
<title>Accès refusé</title><style>
 body{margin:0;height:100vh;display:grid;place-items:center;background:#0a0e1f;
      font-family:system-ui,sans-serif;color:#e8ecf7}
 .box{text-align:center;max-width:460px;padding:40px}
 .lock{font-size:64px;margin-bottom:10px}
 h1{font-size:28px;margin:0 0 10px;color:#f87171}
 p{color:#8b97bd;line-height:1.6;font-size:15px}
 .ip{font-family:ui-monospace,monospace;color:#f59e0b}
 .tag{margin-top:24px;font-size:12px;color:#5b667d}
 .tag b{background:linear-gradient(135deg,#4f7cff,#22d3ee);-webkit-background-clip:text;background-clip:text;color:transparent}
</style></head><body><div class="box">
 <div class="lock">🚫</div>
 <h1>Accès refusé</h1>
 <p>Votre adresse IP <span class="ip">{IP}</span> a été identifiée comme malveillante
    et bloquée par le système de défense.</p>
 <div class="tag">Protégé par CYBER <b>3ASSES</b> · IDPS intelligent</div>
</div></body></html>"""


@app.before_request
def block_banned():
    ip = request.remote_addr
    if ip in banned_ips():
        return make_response(DENIED.replace("{IP}", ip), 403)


def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    c = con.cursor()
    c.execute("CREATE TABLE users (username TEXT, password TEXT, balance INTEGER, iban TEXT)")
    c.execute("CREATE TABLE products (name TEXT, price TEXT, tag TEXT)")
    users = [
        ("admin", "S3cur3P@ss2024", 184200, "TN59 1000 6035 0000 1234 5678"),
        ("anas", "anas2024", 7430, "TN59 1000 6035 0000 2222 1111"),
        ("sara", "sunshine", 2210, "TN59 1000 6035 0000 3333 2222"),
        ("khalil", "football", 15680, "TN59 1000 6035 0000 4444 3333"),
    ]
    c.executemany("INSERT INTO users VALUES (?,?,?,?)", users)
    products = [
        ("Carte Visa Platinum", "0 TND / an", "Premium"),
        ("Compte Epargne Plus", "3.5% / an", "Epargne"),
        ("Assurance Habitation", "120 TND / an", "Assurance"),
        ("Credit Auto Flash", "5.9% TAEG", "Credit"),
        ("Pack Jeune Pro", "Gratuit", "Jeune"),
    ]
    c.executemany("INSERT INTO products VALUES (?,?,?)", products)
    con.commit()
    con.close()


# ---------- shared shell / design ----------
SHELL = """<!doctype html><html lang="fr"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NovaBank</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
 *{box-sizing:border-box;margin:0;padding:0}
 :root{--bg:#070b1a;--card:#0f1630;--card2:#141c3d;--line:#1e2a52;--txt:#e8ecf7;--mut:#8b97bd;
       --brand:#4f7cff;--brand2:#22d3ee;--grad:linear-gradient(135deg,#4f7cff,#22d3ee)}
 body{font-family:Inter,system-ui,sans-serif;background:
      radial-gradient(900px 500px at 85% -10%,rgba(79,124,255,.18),transparent 60%),
      radial-gradient(700px 400px at 10% 110%,rgba(34,211,238,.12),transparent 55%),var(--bg);
      color:var(--txt);min-height:100vh}
 a{color:inherit;text-decoration:none}
 .nav{display:flex;align-items:center;justify-content:space-between;padding:18px 40px;
      border-bottom:1px solid var(--line);background:rgba(10,15,35,.6);backdrop-filter:blur(10px);
      position:sticky;top:0;z-index:5}
 .logo{font-weight:800;font-size:22px;letter-spacing:-.5px}
 .logo b{background:var(--grad);-webkit-background-clip:text;background-clip:text;color:transparent}
 .nav .links{display:flex;gap:26px;font-size:14px;color:var(--mut);font-weight:500}
 .nav .links a:hover{color:var(--txt)}
 .btn{background:var(--grad);color:#fff;border:none;padding:11px 20px;border-radius:12px;
      font-weight:600;font-size:14px;cursor:pointer;font-family:inherit;
      box-shadow:0 8px 24px rgba(79,124,255,.35);transition:.15s}
 .btn:hover{transform:translateY(-1px);box-shadow:0 12px 30px rgba(79,124,255,.5)}
 .ghost{background:transparent;border:1px solid var(--line);color:var(--txt);box-shadow:none}
 .wrap{max-width:1080px;margin:0 auto;padding:48px 40px}
 .hero{display:grid;grid-template-columns:1.1fr .9fr;gap:40px;align-items:center;padding:30px 0 50px}
 .hero h1{font-size:46px;line-height:1.1;letter-spacing:-1.5px;font-weight:800}
 .hero h1 span{background:var(--grad);-webkit-background-clip:text;background-clip:text;color:transparent}
 .hero p{color:var(--mut);font-size:17px;margin:18px 0 26px;line-height:1.6}
 .panel{background:linear-gradient(160deg,var(--card),var(--card2));border:1px solid var(--line);
        border-radius:22px;padding:26px;box-shadow:0 30px 70px rgba(0,0,0,.45)}
 .balcard{background:var(--grad);border-radius:20px;padding:24px;color:#fff;position:relative;overflow:hidden}
 .balcard:before{content:"";position:absolute;right:-30px;top:-30px;width:140px;height:140px;
        background:rgba(255,255,255,.15);border-radius:50%}
 .balcard .lbl{opacity:.85;font-size:13px}.balcard .amt{font-size:34px;font-weight:800;margin:6px 0 18px}
 .balcard .chip{font-family:monospace;letter-spacing:2px;opacity:.9}
 .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:18px;margin-top:14px}
 .prod{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px;transition:.15s}
 .prod:hover{border-color:var(--brand);transform:translateY(-2px)}
 .prod .tag{display:inline-block;font-size:11px;color:var(--brand2);border:1px solid var(--line);
        padding:3px 9px;border-radius:999px;margin-bottom:10px}
 .prod h3{font-size:15px;margin-bottom:6px}.prod .price{color:var(--mut);font-size:14px}
 .form{max-width:400px;margin:60px auto}
 .form h2{font-size:26px;margin-bottom:6px}.form .sub{color:var(--mut);margin-bottom:24px;font-size:14px}
 .field{margin-bottom:16px}.field label{display:block;font-size:13px;color:var(--mut);margin-bottom:7px}
 .field input{width:100%;padding:13px 15px;background:var(--bg);border:1px solid var(--line);
        border-radius:12px;color:var(--txt);font-size:15px;font-family:inherit}
 .field input:focus{outline:none;border-color:var(--brand)}
 .msg{padding:12px 15px;border-radius:12px;font-size:14px;margin-bottom:16px}
 .err{background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.4);color:#fca5a5}
 .okmsg{background:rgba(34,197,94,.12);border:1px solid rgba(34,197,94,.4);color:#86efac}
 .searchbar{display:flex;gap:10px;margin:22px 0}
 .searchbar input{flex:1;padding:13px 15px;background:var(--bg);border:1px solid var(--line);
        border-radius:12px;color:var(--txt);font-size:15px;font-family:inherit}
 table{width:100%;border-collapse:collapse;margin-top:8px}
 th,td{text-align:left;padding:12px 10px;border-bottom:1px solid var(--line);font-size:14px}
 th{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.5px}
 .foot{color:var(--mut);font-size:13px;text-align:center;padding:30px;border-top:1px solid var(--line)}
</style></head><body>
<div class="nav">
 <div class="logo">Nova<b>Bank</b></div>
 <div class="links"><a href="/">Accueil</a><a href="/dashboard">Espace client</a><a href="#">Cartes</a><a href="#">Aide</a></div>
 <a href="/login"><button class="btn">Se connecter</button></a>
</div>
{BODY}
<div class="foot">NovaBank © 2026 · Démo pédagogique — application volontairement vulnérable (projet Cyber 3asses)</div>
</body></html>"""


def page(body):
    return SHELL.replace("{BODY}", body)


@app.route("/")
def home():
    con = sqlite3.connect(DB)
    rows = con.execute("SELECT name, price, tag FROM products").fetchall()
    con.close()
    cards = "".join(
        f'<div class="prod"><span class="tag">{t}</span><h3>{n}</h3>'
        f'<div class="price">{p}</div></div>'
        for n, p, t in rows
    )
    body = f"""
    <div class="wrap">
      <div class="hero">
        <div>
          <h1>La banque <span>nouvelle génération</span> pour la Tunisie.</h1>
          <p>Ouvrez un compte en 5 minutes, gérez vos cartes, épargnez intelligemment.
             Zéro frais caché, sécurité de niveau bancaire.</p>
          <a href="/login"><button class="btn">Accéder à mon espace</button></a>
          &nbsp;<button class="btn ghost">Découvrir</button>
        </div>
        <div class="panel">
          <div class="balcard">
            <div class="lbl">Solde disponible</div>
            <div class="amt">— TND</div>
            <div class="chip">•••• •••• •••• 4242</div>
          </div>
        </div>
      </div>
      <h2 style="font-size:22px;margin-bottom:4px">Nos produits</h2>
      <p style="color:var(--mut);font-size:14px">Des offres pensées pour vous.</p>
      <div class="grid">{cards}</div>
    </div>"""
    return page(body)


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        con = sqlite3.connect(DB)
        # VULNERABLE: string-concatenated SQL
        q = f"SELECT username, balance FROM users WHERE username='{u}' AND password='{p}'"
        try:
            row = con.execute(q).fetchone()
        except Exception as e:
            row = None
            msg = f'<div class="msg err">Erreur SQL : {e}</div>'
        con.close()
        if row:
            resp = make_response(redirect("/dashboard"))
            resp.set_cookie("user", row[0])
            return resp
        if not msg:
            msg = '<div class="msg err">Identifiants incorrects.</div>'
    body = f"""
    <div class="wrap"><div class="form panel">
      <h2>Bon retour 👋</h2><div class="sub">Connectez-vous à votre espace NovaBank.</div>
      {msg}
      <form method="post">
        <div class="field"><label>Nom d'utilisateur</label><input name="username" placeholder="admin"></div>
        <div class="field"><label>Mot de passe</label><input name="password" type="password" placeholder="••••••••"></div>
        <button class="btn" style="width:100%">Se connecter</button>
      </form>
    </div></div>"""
    return page(body)


@app.route("/dashboard")
def dashboard():
    user = request.cookies.get("user", "invité")
    q = request.args.get("q", "")
    con = sqlite3.connect(DB)
    bal = con.execute("SELECT balance, iban FROM users WHERE username=?", (user,)).fetchone()
    balance = f"{bal[0]:,} TND".replace(",", " ") if bal else "— TND"
    iban = bal[1] if bal else "•••• •••• ••••"
    results = ""
    if q:
        # VULNERABLE: string-concatenated LIKE + reflected q (XSS)
        sql = f"SELECT name, price, tag FROM products WHERE name LIKE '%{q}%'"
        try:
            rows = con.execute(sql).fetchall()
            trows = "".join(f"<tr><td>{n}</td><td>{p}</td><td>{t}</td></tr>" for n, p, t in rows)
            results = f'<table><tr><th>Produit</th><th>Tarif</th><th>Catégorie</th></tr>{trows}</table>'
        except Exception as e:
            results = f'<div class="msg err">Erreur SQL : {e}</div>'
        # reflected (XSS sink)
        results = f'<p style="color:var(--mut);font-size:14px">Résultats pour : {q}</p>' + results
    con.close()
    body = f"""
    <div class="wrap">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <div><h2 style="font-size:24px">Bonjour, {user}</h2>
        <p style="color:var(--mut);font-size:14px">Voici un aperçu de votre compte.</p></div>
        <a href="/logout"><button class="btn ghost">Déconnexion</button></a>
      </div>
      <div class="panel" style="margin-top:22px">
        <div class="balcard">
          <div class="lbl">Solde disponible</div>
          <div class="amt">{balance}</div>
          <div class="chip">{iban}</div>
        </div>
        <div class="searchbar">
          <form method="get" style="display:flex;gap:10px;width:100%">
            <input name="q" value="{q}" placeholder="Rechercher un produit (ex: Carte)">
            <button class="btn">Rechercher</button>
          </form>
        </div>
        {results}
      </div>
    </div>"""
    return page(body)


@app.route("/logout")
def logout():
    resp = make_response(redirect("/"))
    resp.delete_cookie("user")
    return resp


if __name__ == "__main__":
    init_db()
    print("NovaBank running on http://0.0.0.0:5000  (VULNERABLE demo target)")
    app.run(host="0.0.0.0", port=5000)
