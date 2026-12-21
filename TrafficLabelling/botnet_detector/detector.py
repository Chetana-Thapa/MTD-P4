
import pandas as pd


def detect_bot(df):
    df = df.copy()
    df.columns = df.columns.str.strip()

    p = pd.to_numeric(df['Destination Port'], errors='coerce')
    s = pd.to_numeric(df['Average Packet Size'], errors='coerce')
    fw = pd.to_numeric(df['Total Fwd Packets'], errors='coerce')
    bw = pd.to_numeric(df['Total Backward Packets'], errors='coerce')
    d = pd.to_numeric(df['Flow Duration'], errors='coerce')
    fl = pd.to_numeric(
        df['Total Length of Fwd Packets'], errors='coerce'
    )
    bl = pd.to_numeric(
        df['Total Length of Bwd Packets'], errors='coerce'
    )

    forward_window = pd.to_numeric(
        df['Init_Win_bytes_forward'], errors='coerce'
    )
    backward_window = pd.to_numeric(
        df['Init_Win_bytes_backward'], errors='coerce'
    )

    # Rule 1
    r1 = (
        (p == 8080) &
        (s <= 200) &
        (fw <= 10) &
        (bw <= 10) &
        (d >= 10000)
    )

    # Rule 2c - Updated conditions
    r2c = (
        (fw == 1) &
        (bw == 1) &
        (fl == 6) &
        (bl == 6) &
        (s == 9) &
        (d >= 0) &
        (d <= 100) &
        (
            (forward_window == 237) |
            (backward_window == 16393)
        )
    )

    # Rule 3
    r3 = (
        (p == 8080) &
        (fw >= 15) &
        (bw >= 15) &
        (s >= 250) &
        (d >= 65000)
    )

    # Rule 4
    r4 = (
        (p == 8080) &
        (fw == 1) &
        (bw == 1) &
        (fl == 6) &
        (bl == 6) &
        (s == 9)
    )

    predictions = r1 | r2c | r3 | r4

    return predictions.fillna(False)
