"""
=========================================================
Model Loader

Loads all trained Machine Learning models.

Models:
    Random Forest
    Isolation Forest

Hybrid Quantum-Assisted Malware Detection
=========================================================
"""

import os
import joblib


class ModelLoader:

    def __init__(

        self,

        model_directory="models"

    ):

        self.model_directory = model_directory

        self.random_forest = None

        self.rf_scaler = None

        self.isolation_forest = None

        self.if_scaler = None

    # =====================================================
    # Load Random Forest
    # =====================================================

    def load_random_forest(self):

        print()

        print("=" * 60)

        print("LOADING RANDOM FOREST")

        print("=" * 60)

        model_path = os.path.join(

            self.model_directory,

            "random_forest.pkl"

        )

        scaler_path = os.path.join(

            self.model_directory,

            "scaler.pkl"

        )

        self.random_forest = joblib.load(

            model_path

        )

        self.rf_scaler = joblib.load(

            scaler_path

        )

        print()

        print("Random Forest Loaded")

        print()

    # =====================================================
    # Load Isolation Forest
    # =====================================================

    def load_isolation_forest(self):

        print("=" * 60)

        print("LOADING ISOLATION FOREST")

        print("=" * 60)

        model_path = os.path.join(

            self.model_directory,

            "isolation_forest.pkl"

        )

        scaler_path = os.path.join(

            self.model_directory,

            "isolation_scaler.pkl"

        )

        self.isolation_forest = joblib.load(

            model_path

        )

        self.if_scaler = joblib.load(

            scaler_path

        )

        print()

        print("Isolation Forest Loaded")

        print()

    # =====================================================
    # Load Everything
    # =====================================================

    def load_all(self):

        self.load_random_forest()

        self.load_isolation_forest()

        print("=" * 60)

        print("ALL MODELS LOADED")

        print("=" * 60)

        print()

        return self

    # =====================================================
    # Get Random Forest
    # =====================================================

    def get_random_forest(self):

        return self.random_forest

    # =====================================================
    # Get RF Scaler
    # =====================================================

    def get_rf_scaler(self):

        return self.rf_scaler

    # =====================================================
    # Get Isolation Forest
    # =====================================================

    def get_isolation_forest(self):

        return self.isolation_forest

    # =====================================================
    # Get Isolation Scaler
    # =====================================================

    def get_if_scaler(self):

        return self.if_scaler
    # =====================================================
    # Verify Loaded Models
    # =====================================================

    def verify_models(self):

        print("=" * 60)

        print("VERIFYING MODELS")

        print("=" * 60)

        checks = {

            "Random Forest": self.random_forest is not None,

            "RF Scaler": self.rf_scaler is not None,

            "Isolation Forest": self.isolation_forest is not None,

            "Isolation Scaler": self.if_scaler is not None

        }

        all_loaded = True

        print()

        for name, status in checks.items():

            state = "OK" if status else "FAILED"

            print(f"{name:<25} {state}")

            if not status:

                all_loaded = False

        print()

        return all_loaded

    # =====================================================
    # Model Summary
    # =====================================================

    def summary(self):

        print("=" * 60)

        print("MODEL SUMMARY")

        print("=" * 60)

        print()

        print(

            "Random Forest      :",

            type(self.random_forest).__name__

            if self.random_forest else "Not Loaded"

        )

        print(

            "Isolation Forest   :",

            type(self.isolation_forest).__name__

            if self.isolation_forest else "Not Loaded"

        )

        print()

    # =====================================================
    # Complete Pipeline
    # =====================================================

    def run(self):

        self.load_all()

        if self.verify_models():

            self.summary()

            print("=" * 60)

            print("MODEL LOADER READY")

            print("=" * 60)

            print()

        else:

            raise RuntimeError(

                "One or more models failed to load."

            )

        return self


# =====================================================
# Main
# =====================================================

if __name__ == "__main__":

    loader = ModelLoader()

    loader.run()