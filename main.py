import argparse
import os
import hashlib

from ember_loader import load_benign_samples, load_malware_samples

from classical.static_analysis import extract_static_features
from classical.script_analysis import extract_script_features
from classical.dynamic_analysis import extract_dynamic_features
from classical.cloud_analysis import cloud_scan
from classical.preprocessing import pad_to_power_of_two, normalize
from quantum.swap_test import swap_test
from decision.rule_engine import decide

SCRIPT_EXTENSIONS = [".py", ".sh", ".bat", ".ps1", ".js", ".txt"]

# ---------- CLI ----------
parser = argparse.ArgumentParser(
    description="Quantum Malware Detection (Static + Dynamic + Cloud)"
)
parser.add_argument("--file", required=True, help="Path to file")
args = parser.parse_args()

if not os.path.exists(args.file):
    print("❌ File not found")
    exit(1)

# ---------- FILE HASH ----------
def sha256_hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

file_hash = sha256_hash(args.file)
ext = os.path.splitext(args.file)[1].lower()

print("\n--- Quantum Malware Detection ---")
print(f"File: {args.file}")

# ---------- STATIC ----------
st.subheader("🛰️ Live Threat Scan")

animated_scan([
    "Initializing threat engine",
    "Loading static heuristics",
    "Extracting file features",
    "Preparing quantum registers",
    "Evaluating similarity space",
    "Risk scoring in progress",
    "Finalizing verdict"
])
st.markdown("""
<div style="
    border: 1px solid #00FFCC;
    padding: 14px;
    border-radius: 12px;
    background: rgba(0,255,204,0.04);
    font-family: monospace;
">
<b>🧠 THREAT ANALYSIS STATUS</b><br><br>
⚛️ Quantum Engine: <span style="color:#00FFCC">ACTIVE</span><br>
🧪 Sandbox: <span style="color:#00FFCC">ISOLATED</span><br>
📊 Risk Model: <span style="color:#00FFCC">CALIBRATED</span><br>
🛡️ SOC Mode: <span style="color:#00FFCC">ENABLED</span>
</div>
""", unsafe_allow_html=True)


if ext in SCRIPT_EXTENSIONS:
    static_features = extract_script_features(args.file)
else:
    static_features = extract_static_features(args.file)

# ---------- DYNAMIC (LOCAL SAFE) ----------
dynamic_features = extract_dynamic_features(args.file)

# ---------- INITIAL FEATURE FUSION ----------
raw_features = static_features + dynamic_features
padded = pad_to_power_of_two(raw_features)
unknown = normalize(padded)
TARGET = len(padded)

# ---------- QUANTUM COMPARISON ----------
def quantum_compare(vector):
    b_scores, m_scores = [], []

    for b in benign_samples:
        b_fixed = b[:TARGET] + [0] * (TARGET - len(b))
        score, _ = swap_test(vector, normalize(b_fixed))
        b_scores.append(score)

    for m in malware_samples:
        m_fixed = m[:TARGET] + [0] * (TARGET - len(m))
        score, _ = swap_test(vector, normalize(m_fixed))
        m_scores.append(score)

    return sum(b_scores)/len(b_scores), sum(m_scores)/len(m_scores)

avg_b, avg_m = quantum_compare(unknown)

print(f"Similarity with BENIGN  : {avg_b:.3f}")
print(f"Similarity with MALWARE : {avg_m:.3f}")

initial_result = decide(avg_b, avg_m)
final_result = initial_result

# ---------- CLOUD SCAN (ONLY IF SUSPICIOUS) ----------
if initial_result == "SUSPICIOUS":
    print("\n☁️ Triggering cloud sandbox scan...")

    cloud_features = cloud_scan(file_hash)

    # Re-fuse ALL features
    raw_features = static_features + dynamic_features + cloud_features
    padded = pad_to_power_of_two(raw_features)
    unknown = normalize(padded)
    TARGET = len(padded)

    avg_b, avg_m = quantum_compare(unknown)
    final_result = decide(avg_b, avg_m)

# ---------- FINAL VERDICT ----------
print("\nFINAL VERDICT ➜", final_result)

if final_result == "SAFE":
    print("✅ File is SAFE")
elif final_result == "UNSAFE":
    print("❌ File is MALICIOUS")
else:
    print("⚠️ File remains SUSPICIOUS (manual review recommended)")
def animated_scan(stage_texts):
    progress = st.progress(0)
    status = st.empty()

    total = len(stage_texts)
    for i, text in enumerate(stage_texts, 1):
        status.markdown(f"<p class='cyber-text'>🔍 {text}</p>", unsafe_allow_html=True)
        progress.progress(int(i / total * 100))
        time.sleep(0.6)

    status.markdown("<p class='cyber-text'>✅ Scan pipeline completed</p>", unsafe_allow_html=True)
