import random
import time

def cloud_scan(file_hash):
    """
    Simulated cloud sandbox scan.
    Triggered ONLY for suspicious files.
    """

    # Simulate cloud delay
    time.sleep(1)

    # Simulated cloud behavior indicators
    risk_score = random.uniform(0, 1)
    network_activity = random.randint(0, 5)
    file_drop_activity = random.randint(0, 4)
    persistence_attempts = random.randint(0, 3)

    return [
        risk_score,
        network_activity,
        file_drop_activity,
        persistence_attempts
    ]
