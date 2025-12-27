import json
import os
import random

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
BASE_PATH = os.path.join(PROJECT_ROOT, "data", "ember")
MAX_SAMPLES = 4

def load_features(filename):
    path = os.path.join(BASE_PATH, filename)

    if not os.path.exists(path):
        raise FileNotFoundError(f"EMBER file not found: {path}")

    with open(path, "r") as f:
        data = json.load(f)

    return random.sample(data, min(len(data), MAX_SAMPLES))

def load_benign_samples():
    return load_features("benign_features.json")

def load_malware_samples():
    return load_features("malware_features.json")
