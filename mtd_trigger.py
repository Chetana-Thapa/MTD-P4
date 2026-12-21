
import os
import sys
import subprocess
import pandas as pd


# ==========================================
# PATH CONFIGURATION
# ==========================================

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))

DETECTOR_DIR = os.path.join(
    PROJECT_DIR,
    "TrafficLabelling",
    "botnet_detector"
)

DATASET = os.path.join(
    PROJECT_DIR,
    "TrafficLabelling",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv"
)

CONTROLLER = os.path.join(
    PROJECT_DIR,
    "controller.py"
)


# ==========================================
# IMPORT BOTNET DETECTOR
# ==========================================

sys.path.insert(0, DETECTOR_DIR)

from detector import detect_bot


# ==========================================
# TRIGGER MTD CONTROLLER
# ==========================================

def trigger_mtd():

    print("\n======================================")
    print("BOTNET DETECTED")
    print("======================================")

    print("Triggering MTD controller...")

    if not os.path.exists(CONTROLLER):
        print("ERROR: controller.py not found.")
        return False

    result = subprocess.run(
        [sys.executable, CONTROLLER],
        capture_output=True,
        text=True
    )

    if result.stdout:
        print(result.stdout)

    if result.stderr:
        print("Controller error:")
        print(result.stderr)

    if result.returncode == 0:
        print("MTD controller executed successfully.")
        return True

    print("MTD controller execution failed.")
    return False


# ==========================================
# MAIN DETECTION FUNCTION
# ==========================================

def main():

    print("\n======================================")
    print("BOTNET DETECTION AND MTD SYSTEM")
    print("======================================")

    # Check dataset
    if not os.path.exists(DATASET):
        print("ERROR: Dataset not found:")
        print(DATASET)
        return

    print("\nLoading CIC-IDS2017 dataset...")

    df = pd.read_csv(DATASET)

    df.columns = df.columns.str.strip()

    print("Total flows:", len(df))

    # Run all four detection rules together
    print("\nRunning botnet detector...")

    predictions = detect_bot(df)

    bot_count = int(predictions.sum())
    benign_count = len(predictions) - bot_count

    print("\n======================================")
    print("DETECTION SUMMARY")
    print("======================================")

    print("Total flows:", len(df))
    print("Bot flows detected:", bot_count)
    print("Flows not flagged:", benign_count)

    # Trigger MTD only when a Bot flow is detected
    if bot_count > 0:

        print("\nSuspicious traffic detected.")

        trigger_mtd()

    else:

        print("\nNo Bot traffic detected.")
        print("MTD controller will not be triggered.")

    print("\n======================================")
    print("SYSTEM EXECUTION COMPLETED")
    print("======================================")


# ==========================================
# PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":
    main()
