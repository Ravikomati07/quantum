import pandas as pd
import joblib

# Load models
rf = joblib.load("ml/universal_rf_model.pkl")
iforest = joblib.load("ml/universal_iforest.pkl")

# Load dataset
df = pd.read_csv("datasets/universal_dataset.csv")

# Save metadata
meta = df[["file_path", "file_type", "label"]]

# ML features
X = df.drop(columns=["file_path", "file_type", "label"])

# Random Forest prediction
pred = rf.predict(X)
prob = rf.predict_proba(X)[:, 1]

# Isolation Forest anomaly score
anomaly = -iforest.score_samples(X)

# Build scored dataset
scored = X.copy()
scored["file_path"] = meta["file_path"]
scored["file_type"] = meta["file_type"]
scored["label"] = meta["label"]
scored["prediction"] = pred
scored["probability"] = prob
scored["anomaly_score"] = anomaly

scored.to_csv("datasets/universal_dataset_scored.csv", index=False)

print("Created datasets/universal_dataset_scored.csv")