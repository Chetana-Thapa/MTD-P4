import pandas as pd
from detector import detect_bot


FILE_NAME = '../Friday-WorkingHours-Morning.pcap_ISCX.csv'
OUTPUT_FILE = 'evaluation_results.csv'


df = pd.read_csv(FILE_NAME)
df.columns = df.columns.str.strip()

# Separate Bot and BENIGN
bot = df[df['Label'] == 'Bot'].sample(frac=1, random_state=42)
benign = df[df['Label'] == 'BENIGN'].sample(frac=1, random_state=42)

# 80/20 split
bot_cut = int(len(bot) * 0.8)
benign_cut = int(len(benign) * 0.8)

train = pd.concat([
    bot.iloc[:bot_cut],
    benign.iloc[:benign_cut]
]).sample(frac=1, random_state=42)

test = pd.concat([
    bot.iloc[bot_cut:],
    benign.iloc[benign_cut:]
]).sample(frac=1, random_state=42)

# Run final detector on unseen test data
pred = detect_bot(test)

actual_bot = test['Label'] == 'Bot'
actual_benign = test['Label'] == 'BENIGN'

# Confusion matrix
TP = int((pred & actual_bot).sum())
FP = int((pred & actual_benign).sum())
FN = int(((~pred) & actual_bot).sum())
TN = int(((~pred) & actual_benign).sum())

# Metrics
precision = TP / (TP + FP) if TP + FP else 0
recall = TP / (TP + FN) if TP + FN else 0
f1 = (
    2 * precision * recall / (precision + recall)
    if precision + recall else 0
)
fpr = FP / (FP + TN) if FP + TN else 0

# Create result table
results = pd.DataFrame([{
    'Dataset': 'Friday-WorkingHours-Morning',
    'Split': '80/20 Test',
    'Train Rows': len(train),
    'Test Rows': len(test),
    'Test Bot': int(actual_bot.sum()),
    'Test BENIGN': int(actual_benign.sum()),
    'TP': TP,
    'FP': FP,
    'FN': FN,
    'TN': TN,
    'Detection': round(recall * 100, 2),
    'Precision': round(precision * 100, 2),
    'F1': round(f1 * 100, 2),
    'FPR': round(fpr * 100, 2)
}])

# Save CSV
results.to_csv(OUTPUT_FILE, index=False)

# Display results
print()
print('==============================')
print('80/20 TRAIN-TEST EVALUATION')
print('==============================')

print('TP:', TP)
print('FP:', FP)
print('FN:', FN)
print('TN:', TN)

print()
print('Detection:', round(recall * 100, 2), '%')
print('Precision:', round(precision * 100, 2), '%')
print('F1:', round(f1 * 100, 2), '%')
print('FPR:', round(fpr * 100, 2), '%')

print()
print('Results saved to:', OUTPUT_FILE)
