"""
=========================================================
Quantum Reference Library Builder

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Builds the Quantum Reference Library from the
Universal Scored Dataset.

Author : Maha + ChatGPT
=========================================================
"""

import os
import json
import joblib
import numpy as np
import pandas as pd

from sklearn.preprocessing import StandardScaler


# =========================================================
# Configuration
# =========================================================

DATASET = "datasets/universal_dataset_scored.csv"

MODEL_DIR = "models"

REFERENCE_VECTOR_FILE = os.path.join(
    MODEL_DIR,
    "quantum_reference_vectors.npy"
)

REFERENCE_METADATA_FILE = os.path.join(
    MODEL_DIR,
    "quantum_reference_metadata.json"
)

SCALER_FILE = os.path.join(
    MODEL_DIR,
    "quantum_reference_scaler.pkl"
)

REFERENCE_COUNT = 100


# =========================================================
# Dataset Loading
# =========================================================

print("=" * 70)
print("QUANTUM REFERENCE LIBRARY BUILDER")
print("=" * 70)
print()

if not os.path.exists(DATASET):

    raise FileNotFoundError(

        f"\nDataset not found:\n{DATASET}"

    )

print("Loading Dataset...")
print()

df = pd.read_csv(DATASET)

if df.empty:

    raise RuntimeError(

        "Dataset is empty."

    )

print("Dataset Loaded Successfully")
print()

print(f"Rows    : {len(df)}")
print(f"Columns : {len(df.columns)}")
print()


# =========================================================
# Validate Required Columns
# =========================================================

required_columns = [

    "file_path",

    "file_type",

    "label",

    "prediction",

    "anomaly_score"

]

missing = [

    column

    for column in required_columns

    if column not in df.columns

]

if missing:

    raise RuntimeError(

        f"Missing columns: {missing}"

    )

print("Dataset Validation Passed")
print()


# =========================================================
# Prepare Feature Matrix
# =========================================================

DROP_COLUMNS = [

    "file_path",

    "file_type",

    "label",

    "prediction",

    "anomaly_score"

]

X = df.drop(

    columns=DROP_COLUMNS,

    errors="ignore"

)

X = X.fillna(0)

X = X.astype(np.float32)

print("Feature Matrix Shape :", X.shape)
print()

print("=" * 70)
print("DATASET READY")
print("=" * 70)
print()
# =========================================================
# Select Quantum Reference Samples
# =========================================================

print("=" * 70)
print("SELECTING QUANTUM REFERENCE SAMPLES")
print("=" * 70)
print()

# Isolation Forest:
# More negative anomaly_score = more anomalous

reference_df = df.sort_values(

    by="anomaly_score",

    ascending=True

).head(

    REFERENCE_COUNT

).copy()

print(f"Reference Samples Selected : {len(reference_df)}")
print()

# =========================================================
# Extract Feature Vectors
# =========================================================

reference_vectors = reference_df.drop(

    columns=DROP_COLUMNS,

    errors="ignore"

)

reference_vectors = reference_vectors.fillna(0)

reference_vectors = reference_vectors.astype(np.float32)

print("Reference Matrix Shape :")

print(reference_vectors.shape)

print()

# =========================================================
# Normalize Feature Vectors
# =========================================================

print("=" * 70)
print("NORMALIZING FEATURES")
print("=" * 70)
print()

scaler = StandardScaler()

reference_vectors = scaler.fit_transform(

    reference_vectors

)

print("Normalization Complete")

print()

# =========================================================
# Prepare Metadata
# =========================================================

metadata = []

for index, row in reference_df.iterrows():

    metadata.append({

        "reference_id": len(metadata) + 1,

        "file_path": row["file_path"],

        "file_type": row["file_type"],

        "label": int(row["label"]),

        "prediction": int(row["prediction"]),

        "anomaly_score": float(

            row["anomaly_score"]

        )

    })

print("Metadata Records :", len(metadata))

print()

print("=" * 70)
print("REFERENCE LIBRARY READY")
print("=" * 70)

print()

print("Vectors :", reference_vectors.shape)

print("Metadata:", len(metadata))

print()
# =========================================================
# Save Quantum Reference Library
# =========================================================

print("=" * 70)
print("SAVING QUANTUM REFERENCE LIBRARY")
print("=" * 70)
print()

os.makedirs(

    MODEL_DIR,

    exist_ok=True

)

# ---------------------------------------------------------
# Save Reference Vectors
# ---------------------------------------------------------

np.save(

    REFERENCE_VECTOR_FILE,

    reference_vectors

)

print("Reference vectors saved.")

print(REFERENCE_VECTOR_FILE)

print()

# ---------------------------------------------------------
# Save Scaler
# ---------------------------------------------------------

joblib.dump(

    scaler,

    SCALER_FILE

)

print("Scaler saved.")

print(SCALER_FILE)

print()

# ---------------------------------------------------------
# Save Metadata
# ---------------------------------------------------------

with open(

    REFERENCE_METADATA_FILE,

    "w",

    encoding="utf-8"

) as file:

    json.dump(

        metadata,

        file,

        indent=4

    )

print("Metadata saved.")

print(REFERENCE_METADATA_FILE)

print()

# =========================================================
# Summary
# =========================================================

print("=" * 70)
print("REFERENCE LIBRARY SUMMARY")
print("=" * 70)
print()

print(f"Reference Samples : {len(metadata)}")

print(f"Feature Count     : {reference_vectors.shape[1]}")

print(f"Reference Matrix  : {reference_vectors.shape}")

print()

print("File Types")

print("-" * 70)

print(

    reference_df["file_type"].value_counts()

)

print()

print("Labels")

print("-" * 70)

print(

    reference_df["label"].value_counts()

)

print()

print("Average Anomaly Score")

print("-" * 70)

print(

    reference_df["anomaly_score"].mean()

)

print()

print("=" * 70)
print("Quantum Reference Library Created Successfully")
print("=" * 70)

print()

print("Output Files")

print("-" * 70)

print(REFERENCE_VECTOR_FILE)

print(SCALER_FILE)

print(REFERENCE_METADATA_FILE)