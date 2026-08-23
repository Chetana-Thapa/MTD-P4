import os
import numpy as np
import pandas as pd

from detector import detect_bot


# --------------------------------------------------
# Dataset folder
# Change this path on your friend's Windows computer
# Example:
# DATASET_DIR = r"D:\CIC-IDS2017"
# --------------------------------------------------

DATASET_DIR = r"C:\PATH\TO\CIC-IDS2017"


# --------------------------------------------------
# Output
# --------------------------------------------------

OUTPUT_FILE = os.path.join(
    os.path.dirname(__file__),
    "cross_dataset_results.csv"
)


# --------------------------------------------------
# CIC-IDS2017 files
# --------------------------------------------------

DATASETS = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
]


# --------------------------------------------------
# Clean dataframe
# --------------------------------------------------

def clean_dataframe(df):

    df.columns = df.columns.str.strip()

    df.replace(
        [np.inf, -np.inf],
        np.nan,
        inplace=True
    )

    df.dropna(inplace=True)

    return df


# --------------------------------------------------
# Evaluate one dataset
# --------------------------------------------------

def evaluate_dataset(dataset_path):

    print()
    print("----------------------------------------")
    print("Dataset:", os.path.basename(dataset_path))
    print("----------------------------------------")

    if not os.path.exists(dataset_path):
        print("Dataset not found.")
        return None

    df = pd.read_csv(dataset_path)

    print("Original rows:", len(df))

    df = clean_dataframe(df)

    print("Rows after cleaning:", len(df))

    if "Label" not in df.columns:
        print("Label column not found.")
        return None

    df["Label"] = df["Label"].astype(str).str.strip()

    print()
    print("Labels:")
    print(df["Label"].value_counts().head(20))

    # --------------------------------------------------
    # Any non-BENIGN label is considered attack traffic
    # --------------------------------------------------

    df["ActualAttack"] = (
        df["Label"] != "BENIGN"
    )

    # Run detector
    predictions = detect_bot(df)

    df["Prediction"] = predictions.astype(bool)

    # --------------------------------------------------
    # Confusion matrix
    # --------------------------------------------------

    tp = (
        (df["ActualAttack"] == True)
        &
        (df["Prediction"] == True)
    ).sum()

    tn = (
        (df["ActualAttack"] == False)
        &
        (df["Prediction"] == False)
    ).sum()

    fp = (
        (df["ActualAttack"] == False)
        &
        (df["Prediction"] == True)
    ).sum()

    fn = (
        (df["ActualAttack"] == True)
        &
        (df["Prediction"] == False)
    ).sum()

    total = tp + tn + fp + fn

    # --------------------------------------------------
    # Metrics
    # --------------------------------------------------

    accuracy = (
        (tp + tn) / total
        if total > 0
        else 0
    )

    precision = (
        tp / (tp + fp)
        if (tp + fp) > 0
        else 0
    )

    recall = (
        tp / (tp + fn)
        if (tp + fn) > 0
        else 0
    )

    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0
    )

    fpr = (
        fp / (fp + tn)
        if (fp + tn) > 0
        else 0
    )

    # --------------------------------------------------
    # Print result
    # --------------------------------------------------

    print()
    print("TP:", tp)
    print("TN:", tn)
    print("FP:", fp)
    print("FN:", fn)

    print(
        "Accuracy : {:.2f}%".format(
            accuracy * 100
        )
    )

    print(
        "Precision: {:.2f}%".format(
            precision * 100
        )
    )

    print(
        "Recall   : {:.2f}%".format(
            recall * 100
        )
    )

    print(
        "F1 Score : {:.2f}%".format(
            f1 * 100
        )
    )

    print(
        "FPR      : {:.2f}%".format(
            fpr * 100
        )
    )

    return {
        "Dataset": os.path.basename(dataset_path),
        "Rows": total,
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1,
        "FalsePositiveRate": fpr
    }


# --------------------------------------------------
# Main
# --------------------------------------------------

def main():

    print("========================================")
    print("CIC-IDS2017 CROSS-DATASET EVALUATION")
    print("========================================")

    results = []

    for filename in DATASETS:

        dataset_path = os.path.join(
            DATASET_DIR,
            filename
        )

        result = evaluate_dataset(
            dataset_path
        )

        if result is not None:
            results.append(result)

    if len(results) == 0:
        print()
        print("No datasets were evaluated.")
        print("Check DATASET_DIR and filenames.")
        return

    results_df = pd.DataFrame(results)

    results_df.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print()
    print("========================================")
    print("FINISHED")
    print("========================================")

    print("Results saved to:")
    print(OUTPUT_FILE)


# --------------------------------------------------
# Start
# --------------------------------------------------

if __name__ == "__main__":
    main()