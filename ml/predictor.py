"""
=========================================================
Random Forest Predictor

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Uses the trained Random Forest model to predict
whether a PE file is benign or malicious.

Author : Maha + ChatGPT
=========================================================
"""

import numpy as np

from ml.model_loader import ModelLoader


class MalwarePredictor:

    def __init__(self):

        loader = ModelLoader()

        self.random_forest = loader.load_random_forest()

    # =====================================================
    # Predict
    # =====================================================

    def predict(self, feature_vector):

        feature_vector = np.asarray(
            feature_vector,
            dtype=np.float32
        )

        feature_vector = feature_vector.reshape(1, -1)

        prediction = self.random_forest.predict(
            feature_vector
        )[0]

        probability = self.random_forest.predict_proba(
            feature_vector
        )[0]

        malware_probability = float(
            probability[1] * 100
        )

        benign_probability = float(
            probability[0] * 100
        )

        if prediction == 1:

            label = "Malware"

            confidence = malware_probability

        else:

            label = "Benign"

            confidence = benign_probability

        return {

            "prediction": label,

            "malware_probability": round(
                malware_probability,
                2
            ),

            "benign_probability": round(
                benign_probability,
                2
            ),

            "confidence": round(
                confidence,
                2
            ),

            "model": "Random Forest",

            "dataset": "EMBER 2018 v2"

        }

    # =====================================================
    # Batch Prediction
    # =====================================================

    def predict_batch(self, feature_vectors):

        results = []

        for vector in feature_vectors:

            results.append(

                self.predict(vector)

            )

        return results