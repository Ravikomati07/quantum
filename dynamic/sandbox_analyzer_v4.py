import subprocess
import time
import psutil


def analyze_in_sandbox_v4(file_path, features=None):
    result = {
        "process_spawns": 0,
        "network_connections": 0,
        "cpu_peak": 0,
        "memory_peak_mb": 0,
        "runtime_seconds": 0,
        "behavior_score": 0,
        "behavior_verdict": "Safe",
        "evidence": []
    }

    score = 0
    evidence = []

    try:
        start_time = time.time()

        proc = subprocess.Popen(file_path)
        time.sleep(1)  # allow startup

        ps_proc = psutil.Process(proc.pid)

        # Important: first cpu_percent call initializes measurement
        ps_proc.cpu_percent()

        child_processes = set()
        cpu_peak = 0
        mem_peak = 0
        network_count = 0

        timeout = 8

        while time.time() - start_time < timeout:
            if proc.poll() is not None:
                break

            try:
                cpu = ps_proc.cpu_percent(interval=1)
                mem = ps_proc.memory_info().rss / (1024 * 1024)

                cpu_peak = max(cpu_peak, cpu)
                mem_peak = max(mem_peak, mem)

                children = ps_proc.children(recursive=True)
                for child in children:
                    child_processes.add(child.pid)

                try:
                    connections = ps_proc.net_connections()
                    network_count = max(network_count, len(connections))
                except:
                    pass

            except:
                break

        runtime = round(time.time() - start_time, 2)

        if proc.poll() is None:
            proc.terminate()

        result["process_spawns"] = len(child_processes)
        result["network_connections"] = network_count
        result["cpu_peak"] = round(cpu_peak, 2)
        result["memory_peak_mb"] = round(mem_peak, 2)
        result["runtime_seconds"] = runtime

        # Scoring
        if len(child_processes) > 2:
            score += 25
            evidence.append("Multiple child processes spawned")

        if network_count > 0:
            score += 30
            evidence.append("Network activity detected")

        if cpu_peak > 60:
            score += 20
            evidence.append("High CPU usage detected")

        if mem_peak > 100:
            score += 15
            evidence.append("High memory usage detected")

        if runtime > 6:
            score += 10
            evidence.append("Long-running process observed")

        score = min(score, 100)

        result["behavior_score"] = score

        if score < 25:
            result["behavior_verdict"] = "Safe"
        elif score < 50:
            result["behavior_verdict"] = "Suspicious"
        else:
            result["behavior_verdict"] = "Malicious"

        if not evidence:
            evidence.append("No suspicious runtime behavior detected")

        result["evidence"] = evidence

        return result

    except Exception as e:
        result["behavior_verdict"] = "Error"
        result["evidence"] = [str(e)]
        return result