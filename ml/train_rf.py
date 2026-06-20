import os
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

os.makedirs("ml", exist_ok=True)

# ---------------- DATASET ----------------
data = pd.DataFrame({
    "entropy": [
        5.8, 6.0, 6.2, 6.4, 6.1, 6.3,   # benign
        7.5, 7.8, 8.1, 7.9, 8.2, 7.7    # malware
    ],
    "suspicious_api_count": [
        0, 1, 0, 1, 0, 1,
        6, 8, 10, 12, 15, 20
    ],
    "keyword_hits": [
        0, 0, 1, 0, 0, 1,
        4, 5, 6, 7, 8, 10
    ],
    "import_count": [
        250, 210, 300, 275, 260, 240,
        30, 25, 15, 12, 8, 5
    ],
    "label": [
        0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 1, 1
    ]
})

X = data.drop("label", axis=1)
y = data["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

model = RandomForestClassifier(
    n_estimators=200,
    random_state=42
)

model.fit(X_train, y_train)

pred = model.predict(X_test)
acc = accuracy_score(y_test, pred)

joblib.dump(model, "ml/rf_model.pkl")

print(f"Model Accuracy: {acc*100:.2f}%")
print("Model saved as ml/rf_model.pkl")