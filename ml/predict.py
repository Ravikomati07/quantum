import os
import joblib
import pandas as pd

MODEL_PATH = "ml/rf_model.pkl"

if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError("RF model not found.")

model = joblib.load(MODEL_PATH)


def predict_malware(features):
    input_data = pd.DataFrame([{
        "entropy": features.get("entropy", 0),
        "suspicious_api_count": features.get("suspicious_api_count", 0),
        "keyword_hits": features.get("keyword_hits", 0),
        "import_count": features.get("import_count", 0)
    }])

    prediction = model.predict(input_data)[0]
    probabilities = model.predict_proba(input_data)[0]

    malware_probability = float(round(probabilities[1] * 100, 2))

    return {
        "prediction": "Malware" if prediction == 1 else "Benign",
        "probability": malware_probability
    }