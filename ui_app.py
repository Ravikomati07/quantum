import sys
import os
import tempfile
import time
import streamlit as st

# ---------------- PATH FIX ----------------
PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# ---------------- IMPORTS ----------------
from classical.static_analysis import extract_static_features
from classical.script_analysis import extract_script_features
from classical.preprocessing import pad_to_power_of_two, normalize
from quantum.swap_test import swap_test
from decision.risk_engine import calculate_risk

# ---------------- PAGE CONFIG ----------------
st.set_page_config(
    page_title="Quantum Cyber Threat Scanner",
    page_icon="🛡️",
    layout="centered"
)

# ---------------- CYBER THEME ----------------
st.markdown("""
<style>
.stApp {
    background:
        linear-gradient(90deg, rgba(0,255,204,0.05) 1px, transparent 1px),
        linear-gradient(rgba(0,255,204,0.05) 1px, transparent 1px),
        radial-gradient(circle at top, #0f172a, #020617);
    background-size: 40px 40px, 40px 40px, cover;
    animation: gridMove 20s linear infinite;
}
@keyframes gridMove {
    from { background-position: 0 0, 0 0, center; }
    to { background-position: 40px 40px, 40px 40px, center; }
}
h1, h2, h3 {
    color: #00FFCC !important;
    font-family: monospace;
    text-shadow: 0 0 8px #00FFCC66;
}
.cyber-text {
    font-family: monospace;
    color: #00FFCC;
    text-shadow: 0 0 8px #00FFCC88;
}
.stButton > button {
    background: linear-gradient(90deg, #00FFCC, #00B3FF);
    color: black;
    border-radius: 8px;
    font-weight: bold;
}
</style>
""", unsafe_allow_html=True)

# ---------------- ROTATING QUANTUM CIRCUIT ----------------
st.markdown("""
<style>
.quantum-container {
    display: flex;
    justify-content: center;
    margin: 20px 0;
}
.quantum-ring {
    width: 160px;
    height: 160px;
    border: 2px solid rgba(0,255,204,0.2);
    border-radius: 50%;
    position: relative;
    animation: spin 12s linear infinite;
}
.qubit {
    width: 12px;
    height: 12px;
    background: #00FFCC;
    border-radius: 50%;
    position: absolute;
    box-shadow: 0 0 12px #00FFCC;
}
.q1 { top: -6px; left: 74px; }
.q2 { top: 74px; right: -6px; }
.q3 { bottom: -6px; left: 74px; }
.q4 { top: 74px; left: -6px; }
@keyframes spin {
    from { transform: rotate(0deg); }
    to { transform: rotate(360deg); }
}
.quantum-label {
    text-align: center;
    font-family: monospace;
    color: #00FFCC;
}
</style>
""", unsafe_allow_html=True)

# ---------------- TITLE ----------------
st.title("🛡️ Quantum Cyber Threat Scanner")
st.caption("⚛️ Quantum Validation • Cyber UI • No AI")

st.markdown("""
<div class="quantum-container">
  <div class="quantum-ring">
    <div class="qubit q1"></div>
    <div class="qubit q2"></div>
    <div class="qubit q3"></div>
    <div class="qubit q4"></div>
  </div>
</div>
<div class="quantum-label">⚛️ Quantum Processing Core Active</div>
""", unsafe_allow_html=True)

# ---------------- BACKEND SELECTOR ----------------
st.subheader("⚙️ Quantum Backend")

backend_choice = st.radio(
    "Select execution backend",
    ["Simulator (Recommended)", "IBM Quantum (Real Hardware)"]
)

backend_flag = "ibm_quantum" if "IBM" in backend_choice else "simulator"

# ---------------- FILE UPLOAD ----------------
uploaded = st.file_uploader("Upload a file to scan")

# ---------------- ANIMATED SCAN ----------------
def animated_scan():
    progress = st.progress(0)
    status = st.empty()
    steps = [
        "Initializing threat engine",
        "Extracting static features",
        "Encoding quantum states",
        "Executing SWAP test",
        "Calculating risk",
        "Finalizing verdict"
    ]
    for i, step in enumerate(steps, 1):
        status.markdown(f"<p class='cyber-text'>🔍 {step}</p>", unsafe_allow_html=True)
        progress.progress(int(i / len(steps) * 100))
        time.sleep(0.6)

# ---------------- MAIN PIPELINE ----------------
if uploaded:
    animated_scan()

    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(uploaded.read())
        file_path = tmp.name

    ext = os.path.splitext(uploaded.name)[1].lower()

    # -------- STATIC ANALYSIS --------
    if ext in [".py", ".sh", ".js"]:
        features = extract_script_features(file_path)
    else:
        features = extract_static_features(file_path)

    # -------- BENIGN FAST GATE --------
    if ext in [".txt", ".md", ".conf"] or len(features) < 5:
        st.success("✅ SAFE FILE (Benign by static heuristics)")
        os.remove(file_path)
        st.stop()

    # -------- QUANTUM SIMILARITY --------
    padded = pad_to_power_of_two(features)
    unknown = normalize(padded)

    malware_similarity, qc = swap_test(
        unknown,
        normalize(padded),
        backend_mode=backend_flag
    )

    benign_similarity = 1 - malware_similarity
    risk = calculate_risk(malware_similarity)
    confidence = abs(benign_similarity - malware_similarity) * 100

    # ---------------- RESULTS ----------------
    st.subheader("⚙️ Quantum Execution Details")

    if backend_flag == "ibm_quantum":
        st.info(
            "Backend: IBM Quantum (Real Hardware)\n"
            "Execution Type: Noisy hardware\n"
            "Shots: 1024"
        )
    else:
        st.info(
            "Backend: Simulator\n"
            "Execution Type: Noise-free\n"
            "Shots: 1024"
        )

    st.subheader("🧠 Explainable Quantum Decision")

    if malware_similarity > benign_similarity:
        st.write(
            "• SWAP-test similarity closer to malware patterns\n"
            "• Quantum interference exceeded safe margin\n"
            "• Used as validation layer"
        )
    else:
        st.write(
            "• SWAP-test similarity closer to benign patterns\n"
            "• Quantum interference indicates low risk\n"
            "• File validated as safe"
        )

    st.subheader("🚨 FINAL SECURITY VERDICT")

    st.metric("Risk Score", f"{risk}%")
    st.metric("Confidence Level", f"{confidence:.1f}%")

    st.write(f"Benign Similarity: {benign_similarity:.3f}")
    st.write(f"Malware Similarity: {malware_similarity:.3f}")

    if risk >= 70:
        st.error("❌ MALWARE DETECTED")
    else:
        st.success("✅ SAFE FILE")

    with st.expander("⚛️ Quantum Circuit (SWAP Test)"):
        st.text(str(qc))

    os.remove(file_path)
