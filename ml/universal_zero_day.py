import joblib
import pandas as pd


MODEL_PATH = "ml/universal_iforest.pkl"


def predict_zero_day_universal(features):
    model = joblib.load(MODEL_PATH)

    model_features = {
        "file_size": features["file_size"],
        "entropy": features["entropy"],
        "extension_score": features["extension_score"],
        "keyword_hits": features["keyword_hits"],
        "structure_score": features["structure_score"],
        "suspicious_api_count": features["suspicious_api_count"]
    }

    df = pd.DataFrame([model_features])

    prediction = model.predict(df)[0]

    anomaly_score = model.decision_function(df)[0]

    zero_day_score = round(
        (1 - ((anomaly_score + 1) / 2)) * 100,
        2
    )

    zero_day_score = max(
        0,
        min(100, zero_day_score)
    )

    return {
        "is_anomaly": prediction == -1,
        "zero_day_score": zero_day_score
    }