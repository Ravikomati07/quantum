import numpy as np
import math

def pad_to_power_of_two(vector):
    length = len(vector)
    next_power = 2 ** math.ceil(math.log2(length))
    padded = vector + [0] * (next_power - length)
    return padded

def normalize(vector):
    vector = np.array(vector, dtype=float)
    norm = np.linalg.norm(vector)
    if norm == 0:
        return vector.tolist()
    return (vector / norm).tolist()
