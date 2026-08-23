import os
import sys
import subprocess
import pandas as pd


# --------------------------------------------------
# Import existing bot detector
# --------------------------------------------------

DETECTOR_DIR = os.path.join(
    os.path.dirname(__file__),
    "TrafficLabelling",
    "botnet_detector"
)

sys.path.insert(0, DETECTOR_DIR)

from detector import detect_bot


# --------------------------------------------------
# Dataset path
# Change this path on your friend's Windows computer
# Example:
# DATASET = r"D:\CIC-IDS2017\Friday-WorkingHours-Morning.pcap_ISCX.csv"
# --------------------------------------------------

DATASET = r"C:\PATH\TO\Friday-WorkingHours-Morning.pcap_ISCX.csv"


# --------------------------------------------------
# Controller path
# --------------------------------------------------

CONTROLLER = os.path.join(
    os.path.dirname(__file__),
    "controller.py"
)


# --------------------------------------------------
# Trigger controller
# --------------------------------------------------

def trigger_mtd():

    print()
    print("======================================")
    print("BOTNET DETECTED")
    print("======================================")

    print("Triggering MTD controller...")

    result = subprocess.run(
        [sys.executable, CONTROLLER],
        universal_newlines=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )

    if result.stdout:
        print(result.stdout)

    if result.stderr:
        print(result.stderr)

    if result.returncode == 0:
        print("MTD successfully triggered.")
    else:
        print("MTD controller failed.")


# --------------------------------------------------
# Main
# --------------------------------------------------

def main():

    print("Loading traffic dataset...")

    if not os.path.exists(DATASET):
        print("Dataset not found:")
        print(DATASET)
        print()
        print("Change the DATASET path in mtd_trigger.py")
        return

    # Read dataset
    df = pd.read_csv(DATASET)

    # Remove spaces around column names
    df.columns = df.columns.str.strip()

    print("Total flows: {}".format(len(df)))

    # Check flows one by one
    for index, row in df.iterrows():

        flow = pd.DataFrame([row])

        # Run bot detector
        prediction = detect_bot(flow)

        detected = bool(prediction.iloc[0])

        print(
            "Flow {}: {}".format(
                index,
                "BOT DETECTED" if detected else "BENIGN"
            )
        )

        # Trigger MTD after first bot detection
        if detected:

            trigger_mtd()

            # Trigger only once
            break


# --------------------------------------------------
# Start program
# --------------------------------------------------

if __name__ == "__main__":
    main()