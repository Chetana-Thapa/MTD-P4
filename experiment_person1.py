import csv
import re
import sys
import time
import subprocess
from pathlib import Path
from datetime import datetime, timezone

from controller import get_entry, S1, S4, HOST1, HOST2

TRIALS = 10
H1_PID = int(sys.argv[1])

PROJECT = Path(__file__).resolve().parent
stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

RESULTS = PROJECT / "person1_results" / stamp
RESULTS.mkdir(parents=True, exist_ok=False)

OUTPUT = RESULTS / "switching_results.csv"


def current_path():
    _, forward = get_entry(S1, HOST2)
    _, reverse = get_entry(S4, HOST1)

    if (forward, reverse) == (2, 1):
        return "A"

    if (forward, reverse) == (3, 2):
        return "B"

    raise RuntimeError("Unexpected forwarding configuration.")


check = subprocess.run(
    ["mnexec", "-a", str(H1_PID),
     "ip", "-4", "addr", "show", "dev", "h1-eth0"],
    capture_output=True,
    text=True,
    check=True
)

if "10.0.0.1/24" not in check.stdout:
    raise RuntimeError("Incorrect H1 process ID.")


with OUTPUT.open("w", newline="") as file:

    writer = None

    for trial in range(1, TRIALS + 1):

        source = current_path()
        target = "B" if source == "A" else "A"

        print(f"\nTrial {trial}: {source} -> {target}", flush=True)

        ping = subprocess.Popen(
            ["mnexec", "-a", str(H1_PID),
             "ping", "-n", "-c", "40",
             "-i", "0.1", "-W", "1", "10.0.0.2"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )

        time.sleep(0.6)

        start = time.perf_counter()

        try:
            result = subprocess.run(
                [sys.executable,
                 str(PROJECT / "controller.py"), target],
                capture_output=True,
                text=True,
                timeout=30
            )

            elapsed = (time.perf_counter() - start) * 1000
            active = ping.poll() is None

        finally:
            ping_output, _ = ping.communicate(timeout=15)

        controller_output = result.stdout + result.stderr

        (RESULTS / f"trial_{trial}_controller.log").write_text(
            controller_output
        )

        (RESULTS / f"trial_{trial}_ping.log").write_text(
            ping_output
        )

        print(controller_output)

        timing = re.search(
            r"Controller execution time:\s*([\d.]+)",
            controller_output
        )

        packets = re.search(
            r"(\d+) packets transmitted,\s*(\d+) received",
            ping_output
        )

        rtt = re.search(
            r"rtt min/avg/max/mdev = "
            r"([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)",
            ping_output
        )

        if not packets:
            raise RuntimeError("Ping statistics unavailable.")

        sent, received = map(int, packets.groups())
        loss = (sent - received) / sent * 100

        values = rtt.groups() if rtt else ("", "", "", "")

        success = (
            result.returncode == 0
            and current_path() == target
            and active
        )

        row = {
            "trial": trial,
            "from_path": source,
            "to_path": target,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "controller_time_ms": timing.group(1) if timing else "",
            "total_execution_time_ms": round(elapsed, 3),
            "packets_sent": sent,
            "packets_received": received,
            "packet_loss_percent": round(loss, 4),
            "rtt_min_ms": values[0],
            "rtt_avg_ms": values[1],
            "rtt_max_ms": values[2],
            "rtt_mdev_ms": values[3],
            "ping_active_at_switch_end": active,
            "status": "SUCCESS" if success else "FAILED"
        }

        if writer is None:
            writer = csv.DictWriter(file, fieldnames=row.keys())
            writer.writeheader()

        writer.writerow(row)
        file.flush()

        print(f"Packet loss: {loss:.2f}%")
        print(f"Average RTT: {values[1]} ms")
        print(f"Status: {row['status']}", flush=True)

        if not success:
            break

        time.sleep(1)

print(f"\nResults saved to: {OUTPUT}")
