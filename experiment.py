import csv
import subprocess
import time
from datetime import datetime

TRIALS = 10
OUTPUT_FILE = "/MTD-P4/mtd_results.csv"
results = []
current_path = "B"

for trial in range(1, TRIALS + 1):
    target_path = "A" if current_path == "B" else "B"
    print(f"Trial {trial}: {current_path} -> {target_path}")
    start = time.perf_counter()
    process = subprocess.run(["python3", "/MTD-P4/controller.py", target_path], capture_output=True, text=True)
    elapsed_ms = (time.perf_counter() - start) * 1000
    print(process.stdout)
    if process.returncode != 0:
        print("FAILED:", process.stderr)
        break
    results.append({
        "trial": trial,
        "from_path": current_path,
        "to_path": target_path,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "execution_time_ms": round(elapsed_ms, 3),
        "status": "SUCCESS"
    })
    current_path = target_path
    time.sleep(1)

if results:
    with open(OUTPUT_FILE, "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)
    print(f"Successful switches: {len(results)}/{TRIALS}")
    print(f"Results saved to: {OUTPUT_FILE}")
