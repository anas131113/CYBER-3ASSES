import pandas as pd, numpy as np, joblib
from sklearn.preprocessing import StandardScaler
from sklearn.neural_network import MLPRegressor

df = pd.read_csv("data_live.csv").replace([np.inf, -np.inf], np.nan).dropna()
normal = df[df["Label"] == "normal"]
feat_cols = [c for c in df.columns if c != "Label"]
X = normal[feat_cols].values.astype(float)
print(f"Training autoencoder on {len(X)} 'normal' windows, {len(feat_cols)} features")

scaler = StandardScaler().fit(X)
Xs = scaler.transform(X)

ae = MLPRegressor(hidden_layer_sizes=(6, 3, 6), activation="relu",
                  max_iter=5000, random_state=42)
ae.fit(Xs, Xs)

errors = np.mean((ae.predict(Xs) - Xs) ** 2, axis=1)
threshold = float(errors.max() * 2.0)
print(f"Normal reconstruction error: mean={errors.mean():.3f} max={errors.max():.3f}")
print(f"Anomaly threshold set to {threshold:.3f}")

joblib.dump({"scaler": scaler, "model": ae, "threshold": threshold, "features": feat_cols},
            "anomaly_model.pkl")
print("Saved anomaly_model.pkl")