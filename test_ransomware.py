import os
import time

folder = "sandbox_workspace"
os.makedirs(folder, exist_ok=True)

for i in range(30):
    with open(f"{folder}/file_{i}.encrypted", "w") as f:
        f.write("encrypted content")

    time.sleep(0.1)

print("Simulation completed")
time.sleep(3)