import os
import joblib
import pandas as pd

MODEL_PATH = "ml/iforest_model.pkl"

if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError("IF model not found.")

model = joblib.load(MODEL_PATH)


def predict_zero_day(features):
    input_data = pd.DataFrame([{
        "entropy": features.get("entropy", 0),
        "suspicious_api_count": features.get("suspicious_api_count", 0),
        "keyword_hits": features.get("keyword_hits", 0),
        "import_count": features.get("import_count", 0)
    }])

    prediction = model.predict(input_data)[0]
    score = model.decision_function(input_data)[0]

    anomaly_score = round((1 - (score + 0.5)) * 100, 2)
    anomaly_score = max(0, min(anomaly_score, 100))

    return {
        "is_anomaly": bool(prediction == -1),
        "zero_day_score": anomaly_score
    }