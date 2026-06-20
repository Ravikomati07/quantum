"""
=============================================================
Sandbox Configuration
=============================================================
"""

import os


# ===========================================================
# Virtual Machine
# ===========================================================
VBOXMANAGE = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
VM_NAME = "MalwareLab"

SNAPSHOT_NAME = "Clean_Windows"

TIMEOUT = 30


# ===========================================================
# Guest
# ===========================================================

GUEST_USERNAME = "analyst"

GUEST_PASSWORD = "password"


# ===========================================================
# Guest Paths
# ===========================================================

GUEST_SAMPLE_PATH = r"C:\Samples\sample.exe"

GUEST_LOG_PATH = r"C:\Sandbox\logs"


# ===========================================================
# Host Paths
# ===========================================================

HOST_PROJECT = os.getcwd()

HOST_SAMPLE_FOLDER = os.path.join(

    HOST_PROJECT,

    "uploads"

)

HOST_LOG_FOLDER = os.path.join(

    HOST_PROJECT,

    "sandbox",

    "logs"

)

os.makedirs(

    HOST_LOG_FOLDER,

    exist_ok=True

)