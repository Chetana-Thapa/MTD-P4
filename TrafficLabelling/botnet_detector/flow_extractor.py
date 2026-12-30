
import sys
import pandas as pd
from scapy.all import IP, TCP, PcapReader
from detector import detect_bot


def extract_flows(packets):
    flows = {}

    for pkt in packets:
        if IP not in pkt or TCP not in pkt:
            continue

        ip = pkt[IP]
        tcp = pkt[TCP]

        forward = (ip.src, tcp.sport, ip.dst, tcp.dport, 6)
        backward = (ip.dst, tcp.dport, ip.src, tcp.sport, 6)

        if forward in flows:
            flow = flows[forward]
            flow["fwd"].append(pkt)

        elif backward in flows:
            flow = flows[backward]
            flow["bwd"].append(pkt)

        else:
            flows[forward] = {
                "fwd": [pkt],
                "bwd": []
            }

    results = []

    for key, flow in flows.items():
        fwd = flow["fwd"]
        bwd = flow["bwd"]
        all_packets = fwd + bwd

        fw = len(fwd)
        bw = len(bwd)

        fl = sum(len(p[TCP].payload) for p in fwd)
        bl = sum(len(p[TCP].payload) for p in bwd)

        timestamps = [p.time for p in all_packets]

        duration = int(
            (max(timestamps) - min(timestamps)) * 1000000
        )

        first_payload = len(fwd[0][TCP].payload)

        # Provisional legacy CICFlowMeter compatibility formula
        avg_size = (fl + bl + first_payload) / (fw + bw)

        results.append({
            "Source IP": key[0],
            "Source Port": key[1],
            "Destination IP": key[2],
            "Destination Port": key[3],

            "Total Fwd Packets": fw,
            "Total Backward Packets": bw,

            "Total Length of Fwd Packets": fl,
            "Total Length of Bwd Packets": bl,

            "Average Packet Size": avg_size,
            "Flow Duration": duration,

            "Init_Win_bytes_forward":
                fwd[0][TCP].window,

            "Init_Win_bytes_backward":
                bwd[0][TCP].window if bwd else -1
        })

    return pd.DataFrame(results)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 flow_extractor.py <pcap_file>")
        sys.exit(1)

    with PcapReader(sys.argv[1]) as packets:
        df = extract_flows(packets)

    if df.empty:
        print("No TCP flows captured.")
        sys.exit(0)

    predictions = detect_bot(df)

    df["Classification"] = predictions.map({
        True: "SUSPICIOUS",
        False: "NORMAL"
    })

    print(df.to_string(index=False))
