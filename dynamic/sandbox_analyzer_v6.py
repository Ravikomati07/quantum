import subprocess
import time
import psutil
import os

WATCH_FOLDER = "sandbox_workspace"

SUSPICIOUS_EXTENSIONS = [
    ".encrypted",
    ".locked",
    ".crypto",
    ".enc"
]


def analyze_in_sandbox_v6(file_path, features=None):
    result = {
        "process_spawns": 0,
        "network_connections": 0,
        "memory_peak_mb": 0,
        "runtime_seconds": 0,
        "file_writes": 0,
        "suspicious_files": 0,
        "monitored_processes": [],
        "behavior_score": 0,
        "behavior_verdict": "Safe",
        "evidence": []
    }

    score = 0
    evidence = []

    try:
        os.makedirs(WATCH_FOLDER, exist_ok=True)

        before_files = set(os.listdir(WATCH_FOLDER))
        before_pids = set(psutil.pids())
        net_before = psutil.net_io_counters()

        start_time = time.time()

        # ---------------- EXECUTION FIX ----------------
        ext = os.path.splitext(file_path)[1].lower()

        if ext == ".py":
            subprocess.Popen(["python", file_path])
        elif ext in [".exe", ".bat"]:
            subprocess.Popen(file_path)
        else:
            raise Exception(f"Unsupported file type: {ext}")

        time.sleep(2)

        after_pids = set(psutil.pids())
        new_pids = after_pids - before_pids

        if not new_pids:
            result["behavior_verdict"] = "Error"
            result["evidence"] = ["No spawned processes detected"]
            return result

        # ---------------- FILTER RELEVANT PROCESSES ----------------
        target_name = os.path.basename(file_path).lower()

        browser_names = [
            "chrome.exe",
            "msedge.exe",
            "firefox.exe"
        ]

        allowed_names = browser_names + [target_name, "python.exe"]

        filtered_pids = []

        for pid in new_pids:
            try:
                p = psutil.Process(pid)
                name = p.name().lower()

                if name in allowed_names:
                    filtered_pids.append(pid)
            except:
                continue

        new_pids = set(filtered_pids)

        monitored_processes = []
        mem_peak = 0
        timeout = 8

        # ---------------- MONITOR LOOP ----------------
        while time.time() - start_time < timeout:
            total_mem = 0
            alive = []

            for pid in list(new_pids):
                try:
                    p = psutil.Process(pid)

                    if p.is_running():
                        alive.append(pid)
                        monitored_processes.append(p.name())

                        mem = p.memory_info().rss / (1024 * 1024)
                        total_mem += mem

                except:
                    continue

            mem_peak = max(mem_peak, total_mem)

            if not alive:
                break

            time.sleep(1)

        net_after = psutil.net_io_counters()

        # ---------------- FILE MONITOR ----------------
        after_files = set(os.listdir(WATCH_FOLDER))
        new_files = after_files - before_files

        suspicious_files = 0

        for f in new_files:
            if any(f.lower().endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
                suspicious_files += 1

        network_usage = (
            (net_after.bytes_sent - net_before.bytes_sent)
            + (net_after.bytes_recv - net_before.bytes_recv)
        )

        runtime = round(time.time() - start_time, 2)

        # ---------------- CLEANUP ----------------
        for pid in list(new_pids):
            try:
                psutil.Process(pid).kill()
            except:
                pass

        result["process_spawns"] = len(new_pids)
        result["network_connections"] = int(network_usage)
        result["memory_peak_mb"] = round(mem_peak, 2)
        result["runtime_seconds"] = runtime
        result["file_writes"] = len(new_files)
        result["suspicious_files"] = suspicious_files
        result["monitored_processes"] = list(set(monitored_processes))

        # ---------------- SCORING ----------------
        if len(new_pids) > 15:
            score += 15
            evidence.append("Large number of spawned processes")

        if network_usage > 500000:
            score += 20
            evidence.append("Heavy network activity detected")

        if mem_peak > 500:
            score += 15
            evidence.append("High memory usage detected")

        if len(new_files) > 20:
            score += 40
            evidence.append("Mass file creation detected")

        if suspicious_files > 0:
            score += 40
            evidence.append("Encryption-like file extensions detected")

        if runtime > 7:
            score += 10
            evidence.append("Long-running execution observed")

        if any(p.lower() in browser_names for p in result["monitored_processes"]):
            score = max(score - 20, 0)
            evidence.append("Browser-like multi-process behavior detected")

        score = min(score, 100)

        result["behavior_score"] = score

        if score < 25:
            verdict = "Safe"
        elif score < 50:
            verdict = "Suspicious"
        else:
            verdict = "Malicious"

        result["behavior_verdict"] = verdict

        if not evidence:
            evidence.append("No suspicious runtime behavior detected")

        result["evidence"] = evidence

        return result

    except Exception as e:
        result["behavior_verdict"] = "Error"
        result["evidence"] = [str(e)]
        return result