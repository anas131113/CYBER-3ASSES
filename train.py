import glob, os
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
import joblib

files = glob.glob("data/*.csv")
print("CSV files found:", len(files))

data = pd.concat([pd.read_csv(f, low_memory=False) for f in files], ignore_index=True)
data.columns = data.columns.str.strip()          # CICIDS columns have leading spaces

print("\nAttack types in the data:")
print(data["Label"].value_counts())

drop_cols = [c for c in ["Flow ID","Source IP","Src IP","Destination IP","Dst IP",
                         "Timestamp","Source Port","Src Port","Destination Port","Dst Port"]
             if c in data.columns]
X = data.drop(columns=drop_cols + ["Label"], errors="ignore").select_dtypes(include=[np.number])
X = X.replace([np.inf, -np.inf], np.nan)
y = data["Label"]

mask = ~X.isna().any(axis=1)
X, y = X[mask], y[mask]

if len(X) > 400000:                                # subsample so it trains fast
    X = X.sample(400000, random_state=42)
    y = y.loc[X.index]

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

print("\nTraining Random Forest...")
clf = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=42)
clf.fit(Xtr, ytr)

print("\n=== RESULTS ===")
print(classification_report(yte, clf.predict(Xte)))

joblib.dump({"model": clf, "features": list(X.columns)}, "sentry_model.pkl")
print("Saved sentry_model.pkl —", len(X.columns), "features")