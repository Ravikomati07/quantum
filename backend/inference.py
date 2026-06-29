"""
=========================================================
Inference Engine
Hybrid Quantum-Assisted Malware Detection
=========================================================
"""

import numpy as np
from backend.model_loader import ModelLoader


class InferenceEngine:

    def __init__(self):

        self.loader = ModelLoader().load_all()

        self.rf = self.loader.get_random_forest()
        self.iforest = self.loader.get_isolation_forest()

    # -------------------------------------------------

    def prepare_vector(self, feature_vector):

        if isinstance(feature_vector, list):
            vector = np.array(feature_vector, dtype=float)

        elif isinstance(feature_vector, np.ndarray):
            vector = feature_vector.astype(float)

        else:
            raise TypeError("Invalid feature vector.")

        return vector.reshape(1, -1)

    # -------------------------------------------------

    def random_forest_prediction(self, feature_vector):

        vector = self.prepare_vector(feature_vector)

        prediction = self.rf.predict(vector)[0]

        probability = self.rf.predict_proba(vector)[0]

        return {

            "prediction": int(prediction),

            "verdict":
                "Malicious"
                if prediction == 1
                else "Benign",

            "malware_probability":
                float(probability[1]),

            "benign_probability":
                float(probability[0])

        }

    # -------------------------------------------------

    def isolation_prediction(self, feature_vector):

        vector = self.prepare_vector(feature_vector)

        prediction = self.iforest.predict(vector)[0]

        score = self.iforest.decision_function(vector)[0]

        return {

            "prediction": int(prediction),

            "verdict":
                "Anomaly"
                if prediction == -1
                else "Normal",

            "score": float(score)

        }

    # -------------------------------------------------

    def predict(self, feature_vector):

        rf = self.random_forest_prediction(feature_vector)

        iso = self.isolation_prediction(feature_vector)

        return {

            "random_forest": rf,

            "isolation_forest": iso

        }