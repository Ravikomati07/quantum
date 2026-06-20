import joblib
import pandas as pd


MODEL_PATH = "ml/universal_rf_model.pkl"


def predict_universal(features):
    model = joblib.load(MODEL_PATH)

    model_features = {
        "file_size": features["file_size"],
        "entropy": features["entropy"],
        "extension_score": features["extension_score"],
        "keyword_hits": features["keyword_hits"],
        "structure_score": features["structure_score"],
        "suspicious_api_count": features["suspicious_api_count"]
    }

    # Rule-based safe override
    if (
        model_features["entropy"] < 6.8
        and model_features["keyword_hits"] == 0
        and model_features["suspicious_api_count"] == 0
    ):
        return {
            "prediction": "Benign",
            "probability": 5.0
        }

    input_df = pd.DataFrame([model_features])

    prediction = model.predict(input_df)[0]

    probability = float(
        model.predict_proba(input_df)[0][1] * 100
    )

    verdict = (
        "Malicious"
        if prediction == 1
        else "Benign"
    )

    return {
        "prediction": verdict,
        "probability": round(probability, 2)
    }