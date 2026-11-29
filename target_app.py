from flask import Flask, request, render_template_string, redirect, url_for, make_response
import sqlite3, os

app = Flask(__name__)
DB = "target.db"

def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    c = con.cursor()
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT, balance TEXT)")
    c.executemany("INSERT INTO users (username,password,email,balance) VALUES (?,?,?,?)", [
        ("admin", "S3cur3P@ss2024", "admin@novabank.tn", "84,320 TND"),
        ("anas", "anas2024", "anas@novabank.tn", "12,540 TND"),
        ("sara", "sunshine", "sara@novabank.tn", "3,200 TND"),
        ("khalil", "football", "khalil@novabank.tn", "7,890 TND"),
    ])
    c.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price TEXT)")
    c.executemany("INSERT INTO products (name,price) VALUES (?,?)", [
        ("Compte Épargne Plus", "2.5% / an"),
        ("Carte Gold Visa", "120 TND / an"),
        ("Crédit Auto", "6.9% TAEG"),
        ("Assurance Vie Nova", "sur devis"),
    ])
    con.commit()
    con.close()

BASE = """
<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>NovaBank</title>
<style>
 *{box-sizing:border-box;margin:0;padding:0}
 body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0a0e1a;color:#e7ecf5;min-height:100vh}
 .nav{display:flex;align-items:center;justify-content:space-between;padding:18px 40px;background:#0f1424;border-bottom:1px solid #1d2742}
 .logo{font-size:22px;font-weight:800;letter-spacing:-.5px}
 .logo span{color:#4f8cff}
 .nav a{color:#9fb0cc;text-decoration:none;margin-left:22px;font-size:14px}
 .nav a:hover{color:#fff}
 .wrap{max-width:1040px;margin:0 auto;padding:48px 24px}
 .hero{text-align:center;padding:60px 20px}
 .hero h1{font-size:44px;font-weight:800;letter-spacing:-1px;line-height:1.1}
 .hero h1 span{background:linear-gradient(90deg,#4f8cff,#8b5cf6);-webkit-background-clip:text;background-clip:text;color:transparent}
 .hero p{color:#9fb0cc;font-size:18px;margin:18px auto 0;max-width:560px}
 .btn{display:inline-block;background:linear-gradient(90deg,#4f8cff,#6366f1);color:#fff;padding:13px 26px;border-radius:10px;text-decoration:none;font-weight:600;border:0;cursor:pointer;font-size:15px;margin-top:28px}
 .btn:hover{opacity:.92}
 .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:18px;margin-top:48px}
 .card{background:#0f1424;border:1px solid #1d2742;border-radius:14px;padding:22px}
 .card h3{font-size:16px;margin-bottom:6px}
 .card .price{color:#4f8cff;font-weight:700;margin-top:10px}
 .panel{max-width:420px;margin:40px auto;background:#0f1424;border:1px solid #1d2742;border-radius:16px;padding:32px}
 .panel h2{font-size:22px;margin-bottom:6px}
 .panel p.sub{color:#9fb0cc;font-size:14px;margin-bottom:22px}
 label{display:block;font-size:13px;color:#9fb0cc;margin:14px 0 6px}
 input[type=text],input[type=password]{width:100%;padding:12px 14px;background:#0a0e1a;border:1px solid #27324f;border-radius:10px;color:#fff;font-size:15px}
 input:focus{outline:none;border-color:#4f8cff}
 .alert{padding:12px 14px;border-radius:10px;font-size:14px;margin-bottom:16px}
 .alert.err{background:#2a1215;border:1px solid #5b2330;color:#fca5a5}
 .acct{display:flex;align-items:center;justify-content:space-between;background:#0f1424;border:1px solid #1d2742;border-radius:14px;padding:22px;margin-bottom:20px}
 .bal{font-size:28px;font-weight:800;color:#4f8cff}
 .search{display:flex;gap:10px;margin:22px 0}
 .search input{flex:1}
 table{width:100%;border-collapse:collapse;margin-top:10px}
 th,td{text-align:left;padding:11px 10px;border-bottom:1px solid #1d2742;font-size:14px}
 th{color:#7d8db0;font-size:12px;text-transform:uppercase}
 .foot{text-align:center;color:#5c6a88;font-size:13px;padding:30px}
</style></head><body>
<div class="nav"><div class="logo">Nova<span>Bank</span></div>
 <div><a href="/">Accueil</a><a href="/login">Connexion</a><a href="/dashboard">Mon compte</a></div></div>
{body}
<div class="foot">© 2026 NovaBank Tunisie · Démo</div>
</body></html>
"""

def page(body):
    return render_template_string(BASE.replace("{body}", body))

@app.route("/")
def home():
    con = sqlite3.connect(DB); rows = con.execute("SELECT name, price FROM products").fetchall(); con.close()
    cards = "".join(f'<div class="card"><h3>{n}</h3><div class="price">{p}</div></div>' for n, p in rows)
    return page(f"""
    <div class="wrap"><div class="hero">
      <h1>La banque <span>intelligente</span> pour tous</h1>
      <p>Gérez vos comptes, vos cartes et vos crédits en toute simplicité avec NovaBank.</p>
      <a class="btn" href="/login">Accéder à mon espace</a>
    </div>
    <div class="cards">{cards}</div></div>""")

@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        con = sqlite3.connect(DB)
        q = f"SELECT username, balance FROM users WHERE username='{u}' AND password='{p}'"
        try:
            row = con.execute(q).fetchone()
        except Exception as e:
            row = None; msg = f'<div class="alert err">Erreur SQL : {e}</div>'
        con.close()
        if row:
            resp = make_response(redirect(url_for("dashboard")))
            resp.set_cookie("user", row[0]); resp.set_cookie("balance", row[1])
            return resp
        elif not msg:
            msg = '<div class="alert err">Identifiants incorrects.</div>'
    return page(f"""
    <div class="panel"><h2>Connexion</h2><p class="sub">Accédez à votre espace NovaBank.</p>
    {msg}
    <form method="post">
      <label>Nom d'utilisateur</label><input type="text" name="username" autofocus>
      <label>Mot de passe</label><input type="password" name="password">
      <button class="btn" style="width:100%;margin-top:22px" type="submit">Se connecter</button>
    </form></div>""")

@app.route("/dashboard")
def dashboard():
    user = request.cookies.get("user")
    if not user:
        return redirect(url_for("login"))
    balance = request.cookies.get("balance", "—")
    q = request.args.get("q", "")
    results = ""
    if q:
        con = sqlite3.connect(DB)
        sql = f"SELECT name, price FROM products WHERE name LIKE '%{q}%'"
        try:
            rows = con.execute(sql).fetchall()
            trs = "".join(f"<tr><td>{n}</td><td>{p}</td></tr>" for n, p in rows) or '<tr><td colspan=2>Aucun résultat</td></tr>'
            results = f'<p style="color:#9fb0cc;font-size:14px">Résultats pour : {q}</p><table><tr><th>Produit</th><th>Tarif</th></tr>{trs}</table>'
        except Exception as e:
            results = f'<div class="alert err">Erreur SQL : {e}</div>'
        con.close()
    return page(f"""
    <div class="wrap">
      <div class="acct"><div><div style="color:#9fb0cc;font-size:13px">Bonjour, {user}</div>
        <div class="bal">{balance}</div><div style="color:#7d8db0;font-size:13px">Solde disponible</div></div>
        <a class="btn" href="/logout" style="margin:0;background:#1d2742">Déconnexion</a></div>
      <h2 style="font-size:18px;margin-bottom:4px">Rechercher un produit</h2>
      <form class="search" method="get">
        <input type="text" name="q" value="{q}" placeholder="ex: carte, crédit, épargne...">
        <button class="btn" style="margin:0" type="submit">Rechercher</button></form>
      {results}
    </div>""")

@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("home")))
    resp.delete_cookie("user"); resp.delete_cookie("balance")
    return resp

if __name__ == "__main__":
    init_db()
    print("NovaBank target running on http://127.0.0.1:5000")
    app.run(host="0.0.0.0", port=5000)