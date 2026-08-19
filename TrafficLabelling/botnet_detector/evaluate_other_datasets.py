import pandas as pd
from detector import detect_bot


datasets = [
    (
        '../Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv',
        'DDoS'
    ),
    (
        '../Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv',
        'PortScan'
    ),
    (
        '../Tuesday-WorkingHours.pcap_ISCX.csv',
        'Tuesday'
    ),
    (
        '../Wednesday-workingHours.pcap_ISCX.csv',
        'Wednesday'
    ),
    (
        '../Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv',
        'Infiltration'
    ),
    (
        '../Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv',
        'Web Attacks'
    )
]


results = []


for file_name, dataset_name in datasets:

    print()
    print("==============================")
    print(dataset_name.upper())
    print("==============================")

    try:
        df = pd.read_csv(
            file_name,
            low_memory=False,
            encoding='latin1'
        )

        df.columns = df.columns.str.strip()

        # Numeric features
        p = pd.to_numeric(
            df['Destination Port'], errors='coerce'
        )

        sp = pd.to_numeric(
            df['Source Port'], errors='coerce'
        )

        s = pd.to_numeric(
            df['Average Packet Size'], errors='coerce'
        )

        fw = pd.to_numeric(
            df['Total Fwd Packets'], errors='coerce'
        )

        bw = pd.to_numeric(
            df['Total Backward Packets'], errors='coerce'
        )

        d = pd.to_numeric(
            df['Flow Duration'], errors='coerce'
        )

        fl = pd.to_numeric(
            df['Total Length of Fwd Packets'],
            errors='coerce'
        )

        bl = pd.to_numeric(
            df['Total Length of Bwd Packets'],
            errors='coerce'
        )

        # ==============================
        # R1
        # ==============================

        r1 = (
            (p == 8080) &
            (s <= 200) &
            (fw <= 10) &
            (bw <= 10) &
            (d >= 10000)
        )

        # ==============================
        # R2c
        # ==============================

        r2c = (
            (fw == 1) &
            (bw == 1) &
            (fl == 6) &
            (bl == 6) &
            (s == 9) &
            (d <= 100) &
            (sp == 8080)
        )

        # ==============================
        # R3
        # ==============================

        r3 = (
            (p == 8080) &
            (fw >= 15) &
            (bw >= 15) &
            (s >= 250) &
            (d >= 65000)
        )

        # ==============================
        # R4
        # ==============================

        r4 = (
            (p == 8080) &
            (fw == 1) &
            (bw == 1) &
            (fl == 6) &
            (bl == 6) &
            (s == 9)
        )

        # Final detector
        pred = detect_bot(df)

        benign = df['Label'] == 'BENIGN'
        attack = ~benign

        total = len(df)
        benign_count = benign.sum()
        attack_count = attack.sum()

        flagged = pred.sum()

        benign_flagged = (
            pred & benign
        ).sum()

        attack_flagged = (
            pred & attack
        ).sum()

        print("Total rows:", total)
        print("BENIGN:", benign_count)
        print("Attack:", attack_count)

        print()
        print("Rule flags:")
        print("R1:", r1.sum())
        print("R2c:", r2c.sum())
        print("R3:", r3.sum())
        print("R4:", r4.sum())

        print()
        print("Total flagged:", flagged)
        print("BENIGN flagged:", benign_flagged)
        print("Attack flagged:", attack_flagged)

        print()
        print("Attack types flagged:")

        flagged_attacks = df.loc[
            pred & attack,
            'Label'
        ].value_counts()

        if len(flagged_attacks) == 0:
            print("None")
        else:
            print(flagged_attacks)

        # Save result
        results.append({
            'Dataset': dataset_name,
            'Total Rows': total,
            'BENIGN': benign_count,
            'Attack': attack_count,
            'R1': r1.sum(),
            'R2c': r2c.sum(),
            'R3': r3.sum(),
            'R4': r4.sum(),
            'Total Flagged': flagged,
            'BENIGN Flagged': benign_flagged,
            'Attack Flagged': attack_flagged
        })

    except Exception as e:
        print("ERROR:", e)


# ==============================
# Save results
# ==============================

results_df = pd.DataFrame(results)

results_df.to_csv(
    'cross_dataset_results.csv',
    index=False
)

print()
print("==============================")
print("RESULTS SAVED")
print("==============================")
print("cross_dataset_results.csv")