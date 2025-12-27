import json
import os

def load_vm_behavior(report_path):
    """
    Loads VMware / Linux sandbox behavior report
    Returns numeric dynamic features
    """

    if not os.path.exists(report_path):
        # No sandbox report → assume no malicious behavior
        return [0, 0, 0, 0]

    try:
        with open(report_path, "r") as f:
            data = json.load(f)
    except Exception:
        return [0, 0, 0, 0]

    return [
        data.get("file_writes", 0),
        data.get("process_spawns", 0),
        data.get("network_attempts", 0),
        1 if data.get("persistence_attempt", False) else 0
    ]
