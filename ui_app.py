"""
======================================================================
Hybrid Quantum Malware Detection System

Professional Streamlit Dashboard

Part 1
----------------------------------------------------------------------

• Page Configuration
• Cyber Theme
• Header
• Upload Section
• File Information

======================================================================
"""

import os
import hashlib
import tempfile

import streamlit as st


# ============================================================
# PAGE CONFIG
# ============================================================

st.set_page_config(

    page_title="Hybrid Quantum Malware Detection",

    page_icon="🛡️",

    layout="wide",

    initial_sidebar_state="collapsed"

)


# ============================================================
# CSS
# ============================================================

st.markdown("""

<style>

/* ---------------------------------------------------------- */
/* Background */
/* ---------------------------------------------------------- */

.stApp{

    background:#0B1220;

}


/* ---------------------------------------------------------- */
/* Hide Streamlit */
/* ---------------------------------------------------------- */

#MainMenu{

    visibility:hidden;

}

footer{

    visibility:hidden;

}

header{

    visibility:hidden;

}


/* ---------------------------------------------------------- */
/* Title */
/* ---------------------------------------------------------- */

.main-title{

    text-align:center;

    color:#00E5FF;

    font-size:42px;

    font-weight:bold;

    margin-top:15px;

}


/* ---------------------------------------------------------- */
/* Subtitle */
/* ---------------------------------------------------------- */

.sub-title{

    text-align:center;

    color:#B8C4D6;

    font-size:18px;

    margin-bottom:30px;

}


/* ---------------------------------------------------------- */
/* Section */
/* ---------------------------------------------------------- */

.section{

    color:#00E5FF;

    font-size:26px;

    font-weight:bold;

    margin-top:25px;

    margin-bottom:15px;

}


/* ---------------------------------------------------------- */
/* Card */
/* ---------------------------------------------------------- */

.card{

    background:#111827;

    border:1px solid #1F2937;

    border-radius:15px;

    padding:20px;

    height:150px;

    transition:.3s;

    box-shadow:0 0 20px rgba(0,229,255,.08);

}


.card:hover{

    transform:translateY(-5px);

    box-shadow:0 0 30px rgba(0,229,255,.20);

}


.card h3{

    color:#00E5FF;

    margin-bottom:15px;

}


.card p{

    color:white;

    font-size:18px;

}


/* ---------------------------------------------------------- */
/* Upload */
/* ---------------------------------------------------------- */

[data-testid="stFileUploader"]{

    background:#111827;

    border-radius:12px;

    padding:20px;

    border:1px solid #1F2937;

}


/* ---------------------------------------------------------- */
/* Buttons */
/* ---------------------------------------------------------- */

.stButton>button{

    width:100%;

    background:#00E5FF;

    color:black;

    border:none;

    font-weight:bold;

    border-radius:10px;

    height:45px;

}


/* ---------------------------------------------------------- */

</style>

""", unsafe_allow_html=True)


# ============================================================
# HEADER
# ============================================================

st.markdown(

"""
<div class="main-title">

🛡 Hybrid Quantum-Assisted Malware Detection System

</div>

""",

unsafe_allow_html=True

)

st.markdown(

"""
<div class="sub-title">

EMBER • Machine Learning • Quantum Similarity • Dynamic Analysis

</div>

""",

unsafe_allow_html=True

)


# ============================================================
# UPLOAD
# ============================================================

st.markdown(

'<div class="section">Upload Executable</div>',

unsafe_allow_html=True

)

uploaded_file = st.file_uploader(

"",

type=[

    "exe",

    "dll",

    "sys"

]

)


# ============================================================
# WAIT
# ============================================================

if uploaded_file is None:

    st.info(

        "Upload an EXE, DLL or SYS file to begin analysis."

    )

    st.stop()


# ============================================================
# SAVE FILE
# ============================================================

temp_dir = tempfile.gettempdir()

file_path = os.path.join(

    temp_dir,

    uploaded_file.name

)

with open(

    file_path,

    "wb"

) as f:

    f.write(

        uploaded_file.getbuffer()

    )


# ============================================================
# FILE DETAILS
# ============================================================

sha256 = hashlib.sha256(

    uploaded_file.getbuffer()

).hexdigest()

size = len(

    uploaded_file.getbuffer()

)

size_mb = round(

    size / (1024 * 1024),

    2

)

extension = uploaded_file.name.split(".")[-1].upper()


# ============================================================
# FILE INFORMATION
# ============================================================

st.markdown(

'<div class="section">File Information</div>',

unsafe_allow_html=True

)

col1, col2, col3, col4 = st.columns(4)


with col1:

    st.markdown(

        f"""

<div class="card">

<h3>📄 Filename</h3>

<p>{uploaded_file.name}</p>

</div>

""",

        unsafe_allow_html=True

    )


with col2:

    st.markdown(

        f"""

<div class="card">

<h3>📦 Size</h3>

<p>{size_mb} MB</p>

</div>

""",

        unsafe_allow_html=True

    )


with col3:

    st.markdown(

        f"""

<div class="card">

<h3>🧩 Type</h3>

<p>{extension}</p>

</div>

""",

        unsafe_allow_html=True

    )


with col4:

    st.markdown(

        f"""

<div class="card">

<h3>🔐 SHA256</h3>

<p style="font-size:12px;">

{sha256[:28]}...

</p>

</div>

""",

        unsafe_allow_html=True

    )
    # ============================================================
# IMPORT ANALYZER
# ============================================================

from backend.universal_analyzer import UniversalAnalyzer


# ============================================================
# ANALYZE SECTION
# ============================================================

st.markdown("")

st.markdown(

    '<div class="section">Malware Analysis</div>',

    unsafe_allow_html=True

)


left, right = st.columns([3, 1])


with right:

    analyze = st.button(

        "🚀 Analyze",

        use_container_width=True

    )


if not analyze:

    st.stop()


# ============================================================
# PROGRESS
# ============================================================

progress = st.progress(0)

status = st.empty()


status.info("Initializing Universal Analyzer...")

progress.progress(5)


analyzer = UniversalAnalyzer()


# ============================================================
# EMBER
# ============================================================

status.info("Extracting EMBER Features...")

progress.progress(20)


# ============================================================
# MACHINE LEARNING
# ============================================================

status.info("Running Machine Learning Models...")

progress.progress(40)


# ============================================================
# QUANTUM
# ============================================================

status.info("Running Quantum Similarity Analysis...")

progress.progress(60)


# ============================================================
# DYNAMIC
# ============================================================

status.info("Running Dynamic Analysis...")

progress.progress(80)


# ============================================================
# FINAL ANALYSIS
# ============================================================

status.info("Calculating Hybrid Risk Score...")


try:

    report = analyzer.run(

        file_path

    )

except Exception as e:

    st.error(e)

    st.stop()


progress.progress(100)

status.success("Analysis Completed Successfully ✅")


st.divider()


# ============================================================
# STORE REPORT
# ============================================================

rf = report["random_forest"]

iso = report["isolation_forest"]

quantum = report["quantum"]

risk = report["risk"]

dynamic = report["dynamic"]
# ============================================================
# RESULTS
# ============================================================

st.markdown(

    '<div class="section">Analysis Results</div>',

    unsafe_allow_html=True

)

# ============================================================
# FINAL VERDICT
# ============================================================

verdict = risk["verdict"]

if verdict.lower() == "benign":

    color = "#22C55E"

elif "low" in verdict.lower():

    color = "#84CC16"

elif "suspicious" in verdict.lower():

    color = "#F59E0B"

else:

    color = "#EF4444"

html = f"""
<div style="
background:{color};
padding:18px;
border-radius:15px;
text-align:center;
font-size:28px;
font-weight:bold;
color:white;
margin-bottom:25px;
">
{verdict}
</div>
"""

st.markdown(html, unsafe_allow_html=True)

# ============================================================
# ENGINE RESULTS
# ============================================================

st.markdown(

'<div class="section">Detection Engines</div>',

unsafe_allow_html=True

)

col1, col2 = st.columns(2)

# ------------------------------------------------------------
# Random Forest
# ------------------------------------------------------------

with col1:

    with st.container(border=True):

        st.subheader("🤖 Random Forest")

        st.write(

            "**Prediction:**",

            rf["verdict"]

        )

        st.progress(

            float(

                rf["malware_probability"]

            )

        )

        st.write(

            f"Malware Probability : "

            f"{rf['malware_probability']:.2%}"

        )

        st.write(

            f"Benign Probability : "

            f"{rf['benign_probability']:.2%}"

        )

# ------------------------------------------------------------
# Isolation Forest
# ------------------------------------------------------------

with col2:

    with st.container(border=True):

        st.subheader("🌲 Isolation Forest")

        st.write(

            "**Prediction:**",

            iso["prediction"]

        )

        st.write(

            "**Anomaly Score:**",

            f"{iso['score']:.5f}"

        )

# ============================================================
# QUANTUM
# ============================================================

col3, col4 = st.columns(2)

with col3:

    with st.container(border=True):

        st.subheader("⚛ Quantum Similarity")

        st.write(

            "**Similarity:**",

            f"{quantum['quantum_similarity']:.4f}"

        )

        st.progress(

            quantum["quantum_similarity"]

        )

        st.write(

            "**Closest Family:**",

            quantum["closest_family"]

        )

        st.write(

            "**Label:**",

            quantum["predicted_label"]

        )

# ============================================================
# DYNAMIC
# ============================================================

with col4:

    with st.container(border=True):

        st.subheader("🖥 Dynamic Analysis")

        if dynamic is None:

            st.warning(

                "Dynamic analysis unavailable."

            )

        else:

            st.write(

                "**Behavior Score:**",

                dynamic["behavior_score"]

            )

            st.write(

                "**Processes:**",

                dynamic["processes_created"]

            )

            st.write(

                "**Registry:**",

                dynamic["registry_changes"]

            )

            st.write(

                "**Network:**",

                dynamic["network_connections"]

            )

            st.write(

                "**Verdict:**",

                dynamic["verdict"]

            )
            
            # ============================================================
# DETECTION REASONS
# ============================================================

st.markdown("")

st.markdown(

    '<div class="section">Detection Reasons</div>',

    unsafe_allow_html=True

)

if len(risk["reasons"]) == 0:

    st.success(

        "✅ No suspicious indicators detected."

    )

else:

    for reason in risk["reasons"]:

        st.warning(reason)


# ============================================================
# RISK GAUGE
# ============================================================

st.markdown("")

st.markdown(

    '<div class="section">Overall Risk</div>',

    unsafe_allow_html=True

)

score = float(risk["risk_score"])

st.progress(

    min(score / 100.0, 1.0)

)

st.metric(

    "Overall Risk Score",

    f"{score:.1f}/100"

)


# ============================================================
# SUMMARY TABLE
# ============================================================

st.markdown("")

st.markdown(

    '<div class="section">Summary</div>',

    unsafe_allow_html=True

)

summary = {

    "Filename": uploaded_file.name,

    "Random Forest": rf["verdict"],

    "Isolation Forest": str(iso["prediction"]),

    "Quantum": quantum["predicted_label"],

    "Risk Level": risk["risk_level"],

    "Final Verdict": risk["verdict"]

}

st.json(summary)


# ============================================================
# DOWNLOAD REPORT
# ============================================================

st.markdown("")

st.markdown(

    '<div class="section">Download Report</div>',

    unsafe_allow_html=True

)

report_text = f"""

====================================================

Hybrid Quantum Malware Detection Report

====================================================

Filename

{uploaded_file.name}

SHA256

{sha256}

Extension

{extension}

Size

{size_mb} MB


------------------------------

Random Forest

------------------------------

Prediction : {rf['verdict']}

Malware Probability : {rf['malware_probability']:.4f}

Benign Probability : {rf['benign_probability']:.4f}


------------------------------

Isolation Forest

------------------------------

Prediction : {iso['prediction']}

Anomaly Score : {iso['score']:.6f}


------------------------------

Quantum Similarity

------------------------------

Similarity : {quantum['quantum_similarity']:.4f}

Closest Family : {quantum['closest_family']}

Prediction : {quantum['predicted_label']}


------------------------------

Risk

------------------------------

Risk Score : {risk['risk_score']}

Risk Level : {risk['risk_level']}

Confidence : {risk['confidence']}

Verdict : {risk['verdict']}


------------------------------

Reasons

------------------------------

"""

if len(risk["reasons"]) == 0:

    report_text += "\nNo suspicious indicators detected."

else:

    for r in risk["reasons"]:

        report_text += f"\n• {r}"


if dynamic is not None:

    report_text += f"""



------------------------------

Dynamic Analysis

------------------------------

Behavior Score : {dynamic['behavior_score']}

Processes : {dynamic['processes_created']}

Registry : {dynamic['registry_changes']}

Network : {dynamic['network_connections']}

Verdict : {dynamic['verdict']}

"""


st.download_button(

    "📄 Download Analysis Report",

    report_text,

    file_name="Malware_Report.txt",

    mime="text/plain"

)


# ============================================================
# FOOTER
# ============================================================

st.markdown("---")

st.markdown(

"""

<center>

<h4 style="color:#00E5FF;">

Hybrid Quantum-Assisted Malware Detection and Zero-Day Threat Analysis

</h4>

<p style="color:gray;">

Powered by EMBER • Machine Learning • Quantum Similarity • Dynamic Analysis

</p>

</center>

""",

unsafe_allow_html=True

)