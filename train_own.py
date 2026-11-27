import pandas as pd, numpy as np, joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

df = pd.read_csv("data_live.csv")
df = df.replace([np.inf, -np.inf], np.nan).dropna()

print("Your captured data:")
print(df["Label"].value_counts())

X = df.drop(columns=["Label"])
y = df["Label"]

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
clf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42)
clf.fit(Xtr, ytr)

print("\n=== RESULTS (your own traffic) ===")
print(classification_report(yte, clf.predict(Xte)))

joblib.dump({"model": clf, "features": list(X.columns)}, "sentry_live_model.pkl")
print("Saved sentry_live_model.pkl — trained on YOUR traffic, matches the live extractor")