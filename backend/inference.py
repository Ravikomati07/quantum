"""
=========================================================
Inference Engine

Uses all trained ML models to analyse
feature vectors.

Models

Random Forest
Isolation Forest

=========================================================
"""

import numpy as np

from backend.model_loader import ModelLoader


class InferenceEngine:

    def __init__(self):

        self.loader = ModelLoader()

        self.loader.load_all()

        self.rf = self.loader.get_random_forest()

        self.rf_scaler = self.loader.get_rf_scaler()

        self.iforest = self.loader.get_isolation_forest()

        self.if_scaler = self.loader.get_if_scaler()

    # =====================================================
    # Prepare Feature Vector
    # =====================================================

    def prepare_vector(

        self,

        feature_vector

    ):

        if isinstance(

            feature_vector,

            list

        ):

            vector = np.array(

                feature_vector,

                dtype=float

            )

        elif isinstance(

            feature_vector,

            np.ndarray

        ):

            vector = feature_vector.astype(

                float

            )

        else:

            raise TypeError(

                "Feature vector must be list or numpy array."

            )

        vector = vector.reshape(

            1,

            -1

        )

        return vector

    # =====================================================
    # Random Forest Prediction
    # =====================================================

    def random_forest_prediction(

        self,

        feature_vector

    ):

        vector = self.prepare_vector(

            feature_vector

        )

        vector = self.rf_scaler.transform(

            vector

        )

        prediction = self.rf.predict(

            vector

        )[0]

        probability = self.rf.predict_proba(

            vector

        )[0]

        malware_probability = float(

            probability[1]

        )

        benign_probability = float(

            probability[0]

        )

        verdict = (

            "Malware"

            if prediction == 1

            else

            "Benign"

        )

        return {

            "prediction": int(prediction),

            "verdict": verdict,

            "malware_probability": malware_probability,

            "benign_probability": benign_probability

        }

    # =====================================================
    # Isolation Forest Prediction
    # =====================================================

    def isolation_prediction(

        self,

        feature_vector

    ):

        vector = self.prepare_vector(

            feature_vector

        )

        vector = self.if_scaler.transform(

            vector

        )

        prediction = self.iforest.predict(

            vector

        )[0]

        score = self.iforest.decision_function(

            vector

        )[0]

        verdict = (

            "Normal"

            if prediction == 1

            else

            "Anomalous"

        )

        return {

            "prediction": int(prediction),

            "score": float(score),

            "verdict": verdict

        }
        # =====================================================
    # Unified Prediction
    # =====================================================

    def predict(self, feature_vector):

        rf_result = self.random_forest_prediction(

            feature_vector

        )

        if_result = self.isolation_prediction(

            feature_vector

        )

        result = {

            "malware_prediction": rf_result["prediction"],

            "malware_verdict": rf_result["verdict"],

            "malware_probability": rf_result["malware_probability"],

            "benign_probability": rf_result["benign_probability"],

            "anomaly_prediction": if_result["prediction"],

            "anomaly_verdict": if_result["verdict"],

            "anomaly_score": if_result["score"]

        }

        return result

    # =====================================================
    # Pretty Print Results
    # =====================================================

    def print_result(

        self,

        result

    ):

        print()

        print("=" * 60)

        print("INFERENCE RESULT")

        print("=" * 60)

        print()

        print(

            f"Malware Verdict      : {result['malware_verdict']}"

        )

        print(

            f"Malware Probability  : {result['malware_probability']:.6f}"

        )

        print(

            f"Benign Probability   : {result['benign_probability']:.6f}"

        )

        print()

        print(

            f"Anomaly Verdict      : {result['anomaly_verdict']}"

        )

        print(

            f"Anomaly Score        : {result['anomaly_score']:.6f}"

        )

        print()

    # =====================================================
    # Batch Prediction
    # =====================================================

    def batch_predict(

        self,

        feature_vectors

    ):

        results = []

        for vector in feature_vectors:

            results.append(

                self.predict(

                    vector

                )

            )

        return results

    # =====================================================
    # Health Check
    # =====================================================

    def health(self):

        return {

            "random_forest_loaded":

                self.rf is not None,

            "rf_scaler_loaded":

                self.rf_scaler is not None,

            "isolation_forest_loaded":

                self.iforest is not None,

            "if_scaler_loaded":

                self.if_scaler is not None

        }
        # =====================================================
    # Complete Analysis
    # =====================================================

    def analyze(self, feature_vector):

        result = self.predict(feature_vector)

        self.print_result(result)

        return result

    # =====================================================
    # Complete Pipeline
    # =====================================================

    def run(self, feature_vector):

        print("=" * 60)
        print("STARTING INFERENCE")
        print("=" * 60)
        print()

        result = self.analyze(feature_vector)

        print("=" * 60)
        print("INFERENCE COMPLETED")
        print("=" * 60)
        print()

        return result


# =====================================================
# Main (Testing)
# =====================================================

if __name__ == "__main__":

    import pandas as pd

    print("=" * 60)
    print("INFERENCE ENGINE TEST")
    print("=" * 60)
    print()

    loader = ModelLoader()

    loader.run()

    dataset = pd.read_parquet(
        "datasets/bodmas/bodmas.parquet"
    )

    dataset = dataset.drop(

        columns=[
            "sha256",
            "family",
            "category"
        ],

        errors="ignore"

    )

    label = dataset["Label"].iloc[0]

    feature_vector = dataset.drop(
        columns=["Label"]
    ).iloc[0].tolist()

    engine = InferenceEngine()

    result = engine.run(feature_vector)

    print("Actual Label :", label)

    print("Predicted    :", result["malware_verdict"])