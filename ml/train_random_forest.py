"""
=========================================================
Random Forest Trainer

Trains the malware classifier using the
BODMAS benchmark dataset.

Dataset:
    datasets/bodmas/bodmas.parquet

Features:
    F1 ... F2381

Label:
    Label

Ignored:
    sha256
    family
    category

Output:
    models/random_forest.pkl
    models/scaler.pkl

=========================================================
"""

import os
import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier


class RandomForestTrainer:

    def __init__(

        self,

        dataset_path="datasets/bodmas/bodmas.parquet",

        model_path="models/random_forest.pkl",

        scaler_path="models/scaler.pkl",

        random_state=42

    ):

        self.dataset_path = dataset_path

        self.model_path = model_path

        self.scaler_path = scaler_path

        self.random_state = random_state

        self.dataset = None

        self.X = None

        self.y = None

        self.scaler = StandardScaler()

        self.model = RandomForestClassifier(

            n_estimators=300,

            criterion="gini",

            max_depth=None,

            min_samples_split=2,

            min_samples_leaf=1,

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

        print("Dataset Loaded Successfully")

        print(

            "Shape :", self.dataset.shape

        )

        print()

        return self.dataset

    # =====================================================
    # Prepare Features
    # =====================================================

    def prepare_features(self):

        print()

        print("=" * 60)

        print("PREPARING FEATURES")

        print("=" * 60)

        columns_to_remove = [

            "sha256",

            "family",

            "category"

        ]

        dataframe = self.dataset.drop(

            columns=columns_to_remove,

            errors="ignore"

        )

        self.y = dataframe["Label"]

        self.X = dataframe.drop(

            columns=["Label"]

        )

        print()

        print(

            "Features :", self.X.shape[1]

        )

        print(

            "Samples :", self.X.shape[0]

        )

        print()

        return self.X, self.y

    # =====================================================
    # Train Test Split
    # =====================================================

    def split_dataset(self):

        print("=" * 60)

        print("TRAIN / TEST SPLIT")

        print("=" * 60)

        X_train, X_test, y_train, y_test = train_test_split(

            self.X,

            self.y,

            test_size=0.20,

            stratify=self.y,

            random_state=self.random_state

        )

        print()

        print(

            "Training Samples :", len(X_train)

        )

        print(

            "Testing Samples :", len(X_test)

        )

        print()

        return (

            X_train,

            X_test,

            y_train,

            y_test

        )
        # =====================================================
    # Scale Features
    # =====================================================

    def scale_features(

        self,

        X_train,

        X_test

    ):

        print("=" * 60)

        print("FEATURE SCALING")

        print("=" * 60)

        X_train_scaled = self.scaler.fit_transform(

            X_train

        )

        X_test_scaled = self.scaler.transform(

            X_test

        )

        print()

        print("Feature Scaling Completed")

        print()

        return (

            X_train_scaled,

            X_test_scaled

        )

    # =====================================================
    # Train Random Forest
    # =====================================================

    def train(

        self,

        X_train,

        y_train

    ):

        print("=" * 60)

        print("TRAINING RANDOM FOREST")

        print("=" * 60)

        self.model.fit(

            X_train,

            y_train

        )

        print()

        print("Training Completed")

        print()

    # =====================================================
    # Evaluate Model
    # =====================================================

    def evaluate(

        self,

        X_test,

        y_test

    ):

        from sklearn.metrics import (

            accuracy_score,

            precision_score,

            recall_score,

            f1_score,

            confusion_matrix,

            classification_report

        )

        print("=" * 60)

        print("MODEL EVALUATION")

        print("=" * 60)

        predictions = self.model.predict(

            X_test

        )

        accuracy = accuracy_score(

            y_test,

            predictions

        )

        precision = precision_score(

            y_test,

            predictions,

            zero_division=0

        )

        recall = recall_score(

            y_test,

            predictions,

            zero_division=0

        )

        f1 = f1_score(

            y_test,

            predictions,

            zero_division=0

        )

        matrix = confusion_matrix(

            y_test,

            predictions

        )

        print()

        print(

            f"Accuracy  : {accuracy:.4f}"

        )

        print(

            f"Precision : {precision:.4f}"

        )

        print(

            f"Recall    : {recall:.4f}"

        )

        print(

            f"F1 Score  : {f1:.4f}"

        )

        print()

        print("Confusion Matrix")

        print(matrix)

        print()

        print("Classification Report")

        print(

            classification_report(

                y_test,

                predictions,

                zero_division=0

            )

        )

        return {

            "accuracy": accuracy,

            "precision": precision,

            "recall": recall,

            "f1": f1,

            "matrix": matrix

        }
        # =====================================================
    # Save Model
    # =====================================================

    def save_model(self):

        print("=" * 60)
        print("SAVING MODEL")
        print("=" * 60)

        os.makedirs("models", exist_ok=True)

        joblib.dump(
            self.model,
            self.model_path
        )

        joblib.dump(
            self.scaler,
            self.scaler_path
        )

        print()

        print("Random Forest Model Saved")

        print(
            "Model  :", self.model_path
        )

        print(
            "Scaler :", self.scaler_path
        )

        print()

    # =====================================================
    # Feature Importance
    # =====================================================

    def feature_importance(self):

        print("=" * 60)

        print("TOP FEATURE IMPORTANCE")

        print("=" * 60)

        importance = self.model.feature_importances_

        ranking = pd.DataFrame({

            "Feature": self.X.columns,

            "Importance": importance

        })

        ranking = ranking.sort_values(

            by="Importance",

            ascending=False

        )

        print()

        print(

            ranking.head(20)

        )

        print()

        return ranking

    # =====================================================
    # Complete Training Pipeline
    # =====================================================

    def run(self):

        self.load_dataset()

        self.prepare_features()

        (

            X_train,

            X_test,

            y_train,

            y_test

        ) = self.split_dataset()

        (

            X_train,

            X_test

        ) = self.scale_features(

            X_train,

            X_test

        )

        self.train(

            X_train,

            y_train

        )

        results = self.evaluate(

            X_test,

            y_test

        )

        self.feature_importance()

        self.save_model()

        print("=" * 60)

        print("TRAINING COMPLETED")

        print("=" * 60)

        print()

        print(

            "Accuracy :",

            round(

                results["accuracy"],

                4

            )

        )

        print(

            "F1 Score :",

            round(

                results["f1"],

                4

            )

        )

        print()

        return results


# =====================================================
# Main
# =====================================================

if __name__ == "__main__":

    trainer = RandomForestTrainer()

    trainer.run()