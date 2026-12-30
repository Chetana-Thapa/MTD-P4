import csv
import json
import re
import sys
import time
import subprocess
from pathlib import Path
from datetime import datetime, timezone

H1_PID = int(sys.argv[1])
TRIALS = 5

PROJECT = Path(__file__).resolve().parent
stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

RESULTS = PROJECT / "person1_results" / stamp
RESULTS.mkdir(parents=True, exist_ok=False)

OUTPUT = RESULTS / "performance_results.csv"


def run(command):
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=60,
        check=True
    )
    return result.stdout


def host_command(*args):
    return run(
        ["mnexec", "-a", str(H1_PID), *args]
    )


with OUTPUT.open("w", newline="") as file:

    writer = None

    for trial in range(1, TRIALS + 1):

        # Alternate test order to reduce ordering bias.
        paths = ("A", "B") if trial % 2 else ("B", "A")

        for path in paths:

            print(
                f"\nTrial {trial} - Path {path}",
                flush=True
            )

            run([
                sys.executable,
                str(PROJECT / "controller.py"),
                path
            ])

            time.sleep(1)

            ping = host_command(
                "ping", "-n", "-c", "20",
                "-i", "0.2", "10.0.0.2"
            )

            (RESULTS / f"path_{path}_trial_{trial}_ping.log").write_text(
                ping
            )

            packets = re.search(
                r"(\d+) packets transmitted,\s*(\d+) received",
                ping
            )

            rtt = re.search(
                r"rtt min/avg/max/mdev = "
                r"([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)",
                ping
            )

            if not packets or not rtt:
                raise RuntimeError("Ping statistics unavailable.")

            sent, received = map(int, packets.groups())

            throughput = host_command(
                "iperf3", "-c", "10.0.0.2",
                "-t", "10", "-J"
            )

            raw_file = RESULTS / (
                f"path_{path}_trial_{trial}_iperf.json"
            )

            raw_file.write_text(throughput)

            data = json.loads(throughput)

            if "error" in data:
                raise RuntimeError(data["error"])

            sender = data["end"]["sum_sent"]
            receiver = data["end"]["sum_received"]

            row = {
                "trial": trial,
                "path": path,
                "packets_sent": sent,
                "packets_received": received,
                "packet_loss_percent": round(
                    (sent - received) / sent * 100, 4
                ),
                "rtt_min_ms": rtt.group(1),
                "rtt_avg_ms": rtt.group(2),
                "rtt_max_ms": rtt.group(3),
                "rtt_mdev_ms": rtt.group(4),
                "sender_throughput_mbps": round(
                    sender["bits_per_second"] / 1000000, 3
                ),
                "receiver_throughput_mbps": round(
                    receiver["bits_per_second"] / 1000000, 3
                ),
                "tcp_retransmissions": sender["retransmits"]
            }

            if writer is None:
                writer = csv.DictWriter(
                    file, fieldnames=row.keys()
                )
                writer.writeheader()

            writer.writerow(row)
            file.flush()

            print(f"Average RTT: {row['rtt_avg_ms']} ms")
            print(f"Packet loss: {row['packet_loss_percent']}%")
            print(
                f"Sender throughput: "
                f"{row['sender_throughput_mbps']} Mbps"
            )
            print(
                f"Receiver throughput: "
                f"{row['receiver_throughput_mbps']} Mbps"
            )

print(f"\nResults saved to: {OUTPUT}")
