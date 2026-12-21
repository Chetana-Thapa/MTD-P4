
import numpy as np
import os
import pandas as pd
from detector_evaluable import detect_bot


# --------------------------------------------------
# Dataset path
# Change this path on your friend's Windows computer
# Example:
# DATASET = r"D:\CIC-IDS2017\Friday-WorkingHours-Morning.pcap_ISCX.csv"
# --------------------------------------------------

DATASET = os.path.join(
    os.path.dirname(__file__),
    "..",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv"
)


# --------------------------------------------------
# Output file
# --------------------------------------------------

OUTPUT_FILE = os.path.join(
    os.path.dirname(__file__),
    "evaluation_results.csv"
)


# --------------------------------------------------
# Clean dataset
# --------------------------------------------------

def clean_dataframe(df):

    # Remove spaces around column names
    df.columns = df.columns.str.strip()

    # Replace infinite values
    df.replace(
        [np.inf, -np.inf],
        np.nan,
        inplace=True
    )

    # Remove rows containing missing values
    df.dropna(inplace=True)

    return df


# --------------------------------------------------
# Main evaluation
# --------------------------------------------------

def main():

    print("========================================")
    print("PRIMARY CIC-IDS2017 BOTNET EVALUATION")
    print("========================================")

    print("Dataset:")
    print(DATASET)

    if not os.path.exists(DATASET):
        print()
        print("ERROR: Dataset not found.")
        print("Change the DATASET path in evaluate.py")
        return

    print()
    print("Loading dataset...")

    df = pd.read_csv(DATASET)

    print("Original rows:", len(df))

    df = clean_dataframe(df)

    print("Rows after cleaning:", len(df))

    if "Label" not in df.columns:
        print("ERROR: Label column not found.")
        print("Available columns:")
        print(df.columns.tolist())
        return

    # Clean labels
    df["Label"] = df["Label"].astype(str).str.strip()

    print()
    print("Labels found:")
    print(df["Label"].value_counts())

    # --------------------------------------------------
    # Keep only Bot and BENIGN traffic
    # --------------------------------------------------

    evaluation_df = df[
        df["Label"].isin(["Bot", "BENIGN"])
    ].copy()

    print()
    print("Selected Bot + BENIGN flows:")
    print(len(evaluation_df))

    print(evaluation_df["Label"].value_counts())

    if len(evaluation_df) == 0:
        print("No Bot/BENIGN flows found.")
        return

    # --------------------------------------------------
    # Run detector
    # --------------------------------------------------

    print()
    print("Running detector...")

    predictions = detect_bot(evaluation_df)

    evaluation_df["Prediction"] = predictions.astype(bool)

    evaluation_df["ActualBot"] = (
        evaluation_df["Label"] == "Bot"
    )

    # --------------------------------------------------
    # Confusion matrix
    # --------------------------------------------------

    tp = (
        (evaluation_df["ActualBot"] == True)
        &
        (evaluation_df["Prediction"] == True)
    ).sum()

    tn = (
        (evaluation_df["ActualBot"] == False)
        &
        (evaluation_df["Prediction"] == False)
    ).sum()

    fp = (
        (evaluation_df["ActualBot"] == False)
        &
        (evaluation_df["Prediction"] == True)
    ).sum()

    fn = (
        (evaluation_df["ActualBot"] == True)
        &
        (evaluation_df["Prediction"] == False)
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

    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn) > 0
        else 0
    )

    # --------------------------------------------------
    # Print results
    # --------------------------------------------------

    print()
    print("========================================")
    print("RESULTS")
    print("========================================")

    print("True Positive :", tp)
    print("True Negative :", tn)
    print("False Positive:", fp)
    print("False Negative:", fn)

    print()
    print(
        "Accuracy           : {:.4f}%".format(
            accuracy * 100
        )
    )

    print(
        "Precision          : {:.4f}%".format(
            precision * 100
        )
    )

    print(
        "Recall             : {:.4f}%".format(
            recall * 100
        )
    )

    print(
        "F1 Score           : {:.4f}%".format(
            f1 * 100
        )
    )

    print(
        "False Positive Rate: {:.4f}%".format(
            false_positive_rate * 100
        )
    )

    # --------------------------------------------------
    # Save summary
    # --------------------------------------------------

    results = pd.DataFrame(
        [
            {
                "Dataset": os.path.basename(DATASET),
                "Total": total,
                "TP": tp,
                "TN": tn,
                "FP": fp,
                "FN": fn,
                "Accuracy": accuracy,
                "Precision": precision,
                "Recall": recall,
                "F1": f1,
                "FalsePositiveRate": false_positive_rate
            }
        ]
    )

    results.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print()
    print("Results saved to:")
    print(OUTPUT_FILE)


# --------------------------------------------------
# Start
# --------------------------------------------------

if __name__ == "__main__":
    main()
