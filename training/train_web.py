import random, joblib
from urllib.parse import unquote_plus
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

random.seed(42)

names = ["admin", "john", "alice", "bob", "test", "mohamed", "anas", "sara", "user1"]
words = ["laptop", "shoes", "book", "phone", "table", "chair", "camera"]
benign = []
for _ in range(500):
    benign.append(str(random.randint(1, 2000)))
    benign.append(random.choice(names))
    benign.append(f"page={random.randint(1, 50)}")
    benign.append(f"search={random.choice(words)}")
    benign.append(f"id={random.randint(1, 500)}")

sqli = [
    "1' OR '1'='1", "1' OR 1=1 -- -", "' OR 'x'='x", "admin' --", "' OR ''='",
    "1' UNION SELECT user, password FROM users -- -", "1'; DROP TABLE users -- -",
    "' OR 1=1#", "1' AND 1=1 -- ", "1' UNION SELECT NULL, version() -- -",
    "1 OR 1=1", "'; EXEC xp_cmdshell('dir') -- ", "1' ORDER BY 5 -- -",
    "' UNION SELECT table_name FROM information_schema.tables -- ",
    "1' AND SLEEP(5) -- -", "1' OR SLEEP(5)#", "%27 OR %271%27=%271",
]
cols = ["user", "password", "username", "email", "credit_card", "ssn"]
tbls = ["users", "admin", "accounts", "members", "customers"]
mal = []
for _ in range(500):
    mal.append(random.choice(sqli))
    mal.append(f"1' UNION SELECT {random.choice(cols)}, {random.choice(cols)} FROM {random.choice(tbls)} -- -")
    mal.append(f"{random.randint(1,100)}' OR {random.randint(1,9)}={random.randint(1,9)} -- -")

X = [unquote_plus(s) for s in benign + mal]
y = ["benign"] * len(benign) + ["sqli"] * len(mal)

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
pipe = Pipeline([
    ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(1, 3))),
    ("clf", LogisticRegression(max_iter=1000)),
])
pipe.fit(Xtr, ytr)

print("=== WEB ATTACK MODEL RESULTS ===")
print(classification_report(yte, pipe.predict(Xte)))

print("Sanity check on real payloads:")
for t in ["1", "admin", "page=3", "search=laptop",
          "1' OR 1=1 -- -", "1' UNION SELECT user, password FROM users -- -", "' OR 'x'='x"]:
    print(f"  {pipe.predict([unquote_plus(t)])[0]:7s} <- {t}")

joblib.dump(pipe, "web_model.pkl")
print("\nSaved web_model.pkl")