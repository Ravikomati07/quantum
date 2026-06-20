import os
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

os.makedirs("ml", exist_ok=True)

data = pd.DataFrame({
    "entropy": [5.8, 6.0, 6.2, 6.4, 6.1, 6.3, 7.5, 7.8, 8.1],
    "suspicious_api_count": [0, 1, 0, 1, 0, 1, 8, 10, 12],
    "keyword_hits": [0, 0, 1, 0, 1, 0, 4, 5, 6],
    "import_count": [250, 210, 300, 275, 260, 240, 40, 20, 8]
})

model = IsolationForest(
    contamination=0.05,
    random_state=42,
    n_estimators=200
)

model.fit(data)

joblib.dump(model, "ml/iforest_model.pkl")

print("Isolation Forest model saved successfully.")