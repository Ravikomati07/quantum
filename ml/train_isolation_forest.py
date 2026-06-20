"""
=========================================================
Isolation Forest Trainer

Trains the Zero-Day anomaly detection model
using ONLY benign samples from the BODMAS dataset.

Dataset:
    datasets/bodmas/bodmas.parquet

Training Data:
    Label == 0

Features:
    F1 ... F2381

Ignored:
    sha256
    family
    category

Output:
    models/isolation_forest.pkl

=========================================================
"""

import os
import joblib
import pandas as pd

from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest


class IsolationForestTrainer:

    def __init__(

        self,

        dataset_path="datasets/bodmas/bodmas.parquet",

        model_path="models/isolation_forest.pkl",

        scaler_path="models/isolation_scaler.pkl",

        random_state=42

    ):

        self.dataset_path = dataset_path

        self.model_path = model_path

        self.scaler_path = scaler_path

        self.random_state = random_state

        self.dataset = None

        self.X = None

        self.scaler = StandardScaler()

        self.model = IsolationForest(

            n_estimators=300,

            contamination="auto",

            random_state=self.random_state,

            n_jobs=-1

        )

    # =====================================================
    # Load Dataset
    # =====================================================

    def load_dataset(self):

        print()

        print("=" * 60)

        print("LOADING BODMAS DATASET")

        print("=" * 60)

        self.dataset = pd.read_parquet(

            self.dataset_path

        )

        print()

        print(

            "Dataset Loaded"

        )

        print(

            "Shape :", self.dataset.shape

        )

        print()

        return self.dataset

    # =====================================================
    # Prepare Benign Samples
    # =====================================================

    def prepare_benign_dataset(self):

        print("=" * 60)

        print("PREPARING BENIGN DATASET")

        print("=" * 60)

        benign = self.dataset[

            self.dataset["Label"] == 0

        ]

        print()

        print(

            "Benign Samples :",

            len(benign)

        )

        benign = benign.drop(

            columns=[

                "Label",

                "sha256",

                "family",

                "category"

            ],

            errors="ignore"

        )

        self.X = benign

        print()

        print(

            "Features :",

            self.X.shape[1]

        )

        print()

        return self.X

    # =====================================================
    # Scale Features
    # =====================================================

    def scale_features(self):

        print("=" * 60)

        print("FEATURE SCALING")

        print("=" * 60)

        self.X = self.scaler.fit_transform(

            self.X

        )

        print()

        print("Scaling Completed")

        print()

        return self.X
        # =====================================================
    # Train Isolation Forest
    # =====================================================

    def train(self):

        print("=" * 60)

        print("TRAINING ISOLATION FOREST")

        print("=" * 60)

        self.model.fit(

            self.X

        )

        print()

        print("Training Completed")

        print()

    # =====================================================
    # Evaluate Training Data
    # =====================================================

    def evaluate(self):

        print("=" * 60)

        print("EVALUATING MODEL")

        print("=" * 60)

        predictions = self.model.predict(

            self.X

        )

        scores = self.model.decision_function(

            self.X

        )

        normal = (predictions == 1).sum()

        anomalies = (predictions == -1).sum()

        print()

        print(

            "Normal Samples   :",

            normal

        )

        print(

            "Anomalous Samples:",

            anomalies

        )

        print()

        print(

            "Average Score :", 

            round(scores.mean(), 6)

        )

        print(

            "Minimum Score :", 

            round(scores.min(), 6)

        )

        print(

            "Maximum Score :", 

            round(scores.max(), 6)

        )

        print()

        return {

            "normal": normal,

            "anomaly": anomalies,

            "average_score": scores.mean(),

            "minimum_score": scores.min(),

            "maximum_score": scores.max()

        }

    # =====================================================
    # Predict Single Feature Vector
    # =====================================================

    def predict(self, feature_vector):

        feature_vector = self.scaler.transform(

            [feature_vector]

        )

        prediction = self.model.predict(

            feature_vector

        )[0]

        score = self.model.decision_function(

            feature_vector

        )[0]

        if prediction == 1:

            verdict = "Normal"

        else:

            verdict = "Anomalous"

        return {

            "prediction": prediction,

            "score": float(score),

            "verdict": verdict

        }
        # =====================================================
    # Save Model
    # =====================================================

    def save_model(self):

        print("=" * 60)

        print("SAVING MODEL")

        print("=" * 60)

        os.makedirs(

            "models",

            exist_ok=True

        )

        joblib.dump(

            self.model,

            self.model_path

        )

        joblib.dump(

            self.scaler,

            self.scaler_path

        )

        print()

        print("Isolation Forest Model Saved")

        print()

        print(

            "Model  :",

            self.model_path

        )

        print(

            "Scaler :",

            self.scaler_path

        )

        print()

    # =====================================================
    # Complete Training Pipeline
    # =====================================================

    def run(self):

        self.load_dataset()

        self.prepare_benign_dataset()

        self.scale_features()

        self.train()

        results = self.evaluate()

        self.save_model()

        print("=" * 60)

        print("ZERO-DAY MODEL TRAINING COMPLETED")

        print("=" * 60)

        print()

        print(

            "Normal Samples :",

            results["normal"]

        )

        print(

            "Detected Anomalies :",

            results["anomaly"]

        )

        print(

            "Average Score :",

            round(

                results["average_score"],

                6

            )

        )

        print()

        return results


# =====================================================
# Main
# =====================================================

if __name__ == "__main__":

    trainer = IsolationForestTrainer()

    trainer.run()