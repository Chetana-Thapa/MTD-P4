import os
import sys
import subprocess
import pandas as pd

# --------------------------------------------------
# Import your existing bot detector
# --------------------------------------------------

DETECTOR_DIR = os.path.join(
    os.path.dirname(__file__),
    "TrafficLabelling",
    "botnet_detector"
)

sys.path.insert(0, DETECTOR_DIR)

from detector import detect_bot


# --------------------------------------------------
# Dataset
# --------------------------------------------------

DATASET = os.path.join(
    DETECTOR_DIR,
    "../Friday-WorkingHours-Morning.pcap_ISCX.csv"
)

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
        ["python3", CONTROLLER],
        text=True,
        capture_output=True
    )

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
        return

    df = pd.read_csv(DATASET)

    df.columns = df.columns.str.strip()

    print("Total flows:", len(df))

    # Check flows one by one
    for index, row in df.iterrows():

        flow = pd.DataFrame([row])

        prediction = detect_bot(flow)

        detected = bool(prediction.iloc[0])

        print(
            f"Flow {index}: "
            f"{'BOT DETECTED' if detected else 'BENIGN'}"
        )

        if detected:

            trigger_mtd()

            # Stop after the first detected bot
            # so the controller is triggered only once.
            break


if __name__ == "__main__":
    main()
