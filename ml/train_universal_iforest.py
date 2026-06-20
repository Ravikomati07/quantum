import pandas as pd
import joblib

from sklearn.ensemble import IsolationForest


DATASET_PATH = "ml/universal_dataset.csv"
MODEL_PATH = "ml/universal_iforest.pkl"


def train_model():
    df = pd.read_csv(DATASET_PATH)

    X = df.drop("label", axis=1)

    model = IsolationForest(
        contamination=0.2,
        random_state=42,
        n_estimators=200
    )

    model.fit(X)

    joblib.dump(model, MODEL_PATH)

    print("Universal Isolation Forest model saved.")


if __name__ == "__main__":
    train_model()