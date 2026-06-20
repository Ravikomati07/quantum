"""
=========================================================
Machine Learning Pipeline

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Runs the complete ML pipeline.

Author : Maha + ChatGPT
=========================================================
"""

from ml.feature_vector import FeatureVector
from ml.preprocess import Preprocessor
from ml.predictor import MalwarePredictor


class MLPipeline:

    def __init__(self):

        self.feature_vector = FeatureVector()

        self.preprocessor = Preprocessor()

        self.predictor = MalwarePredictor()

    # =====================================================
    # Predict File
    # =====================================================

    def predict(self, file_path):

        print("[INFO] Extracting Features...")

        features = self.feature_vector.extract(
            file_path
        )

        print("[INFO] Preprocessing Features...")

        vector = self.preprocessor.transform(
            features
        )

        print("[INFO] Running Random Forest...")

        result = self.predictor.predict(
            vector
        )

        return result