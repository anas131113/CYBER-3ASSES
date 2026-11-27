import pandas as pd, numpy as np, joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

df = pd.read_csv("data/CICIDS2017.csv", low_memory=False)
df.columns = df.columns.str.strip()

# features we can realistically rebuild from live packets
wanted = [
 "Destination Port", "Flow Duration",
 "Total Fwd Packets", "Total Backward Packets",
 "Total Length of Fwd Packets", "Total Length of Bwd Packets",
 "Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s",
 "SYN Flag Count", "ACK Flag Count", "PSH Flag Count", "Average Packet Size",
]
feats = [c for c in wanted if c in df.columns]
print("USING features:", feats)
print("MISSING (not in your CSV):", [c for c in wanted if c not in df.columns])

X = df[feats].replace([np.inf, -np.inf], np.nan)
y = df["Label"]
mask = ~X.isna().any(axis=1)
X, y = X[mask], y[mask]

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
clf = RandomForestClassifier(n_estimators=150, n_jobs=-1, random_state=42)
clf.fit(Xtr, ytr)

print("\n=== LIVE MODEL RESULTS ===")
print(classification_report(yte, clf.predict(Xte)))

joblib.dump({"model": clf, "features": feats}, "sentry_live_model.pkl")
print("Saved sentry_live_model.pkl —", len(feats), "features")