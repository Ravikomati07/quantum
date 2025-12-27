import random

def extract_dynamic_features(file_path):
    """
    SAFE dynamic analysis prototype.
    No real execution.
    """

    execution_time = round(random.uniform(0.1, 3.0), 2)
    file_write_attempts = random.randint(0, 5)
    network_requests = random.randint(0, 4)
    suspicious_commands = random.randint(0, 3)
    process_spawns = random.randint(0, 2)

    return [
        execution_time,
        file_write_attempts,
        network_requests,
        suspicious_commands,
        process_spawns
    ]
