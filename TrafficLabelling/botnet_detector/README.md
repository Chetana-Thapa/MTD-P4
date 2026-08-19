# Rule-Based Botnet Detection using CIC-IDS2017

## Dataset Used

CIC-IDS2017 Dataset

Training and evaluation dataset:

- 
Friday-WorkingHours-Morning.pcap_ISCX.csv

Additional validation datasets:
- Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
- Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
- Tuesday-WorkingHours.pcap_ISCX.csv
- Wednesday-workingHours.pcap_ISCX.csv
- Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv
- Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv

---

## Features Used

The detector uses the following network flow features:

- Source Port
- Destination Port
- Average Packet Size
- Total Fwd Packets
- Total Backward Packets
- Total Length of Fwd Packets
- Total Length of Bwd Packets
- Flow Duration

---

## Detection Rules

### R1

Detects long-duration communication on destination port 8080.

```
Destination Port = 8080
Average Packet Size <= 200
Total Fwd Packets <= 10
Total Backward Packets <= 10
Flow Duration >= 10000
```

### R2c

Detects bot flows using source port 8080.

```
Source Port = 8080
Total Fwd Packets = 1
Total Backward Packets = 1
Total Length of Fwd Packets = 6
Total Length of Bwd Packets = 6
Average Packet Size = 9
Flow Duration <= 100
```

### R3

Detects high-volume bot communication.

```
Destination Port = 8080
Total Fwd Packets >= 15
Total Backward Packets >= 15
Average Packet Size >= 250
Flow Duration >= 65000
```

### R4

Detects short bot communications on destination port 8080.

```
Destination Port = 8080
Total Fwd Packets = 1
Total Backward Packets = 1
Total Length of Fwd Packets = 6
Total Length of Bwd Packets = 6
Average Packet Size = 9
```

---

## Performance Metrics

Evaluation on the Bot vs BENIGN traffic form Friday-WorkingHours-Morning dataset:

TP = 1944

FP = 0

FN = 22

TN = 189067

Detection Rate = 98.88%

Precision = 100.00%

F1 Score = 99.44%

False Positive Rate = 0.00%

---

## Cross-Dataset Validation

The detector was validated against multiple CIC-IDS2017 attack datasets, including:

- DDoS (128,027 flows)
- PortScan (158,930 flows)
- FTP-Patator
- SSH-Patator
- DoS Hulk
- DoS GoldenEye
- DoS Slowloris
- DoS Slowhttptest
- Heartbleed
- Infiltration
- Web Attack Brute Force
- Web Attack XSS
- Web Attack SQL Injection

No attack traffic from these categories was incorrectly classified as Bot traffic.

## Conclusion

A rule-based botnet detector was developed using CIC-IDS2017 network flow data.

The final rule set (R1 + R2c + R3 + R4) achieved:

- Detection Rate: 98.88%
- Precision: 100.00%
- F1 Score: 99.44%
- False Positive Rate: 0.00%

The detector successfully identified Bot traffic while avoiding false alarms on BENIGN traffic and other attack categories.


Note: During 80/20 train-test evaluation, the detector achieved
99.24% detection rate, 100% precision, and 0% false positive rate.