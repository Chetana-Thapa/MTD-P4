import csv
import json
import re
import sys
import time
import subprocess
from pathlib import Path
from datetime import datetime, timezone

H1_PID = int(sys.argv[1])
TRIALS = 10

PROJECT = Path(__file__).resolve().parent

stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

RESULTS = PROJECT / "person1_results" / stamp
RESULTS.mkdir(parents=True, exist_ok=False)

OUTPUT = RESULTS / "redirection_results.csv"

LOG = Path(
    "/home/cowrie/honeypot/var/log/cowrie/cowrie.json"
)


def run_controller(operation, port):
    result = subprocess.run(
        [sys.executable,
         str(PROJECT / "controller.py"),
         "redirect", operation, str(port)],
        capture_output=True,
        text=True,
        timeout=30,
        check=True
    )
    return result.stdout


def run_h1(code, port):
    result = subprocess.run(
        ["mnexec", "-a", str(H1_PID),
         "python3", "-c", code, str(port)],
        capture_output=True,
        text=True,
        timeout=15,
        check=True
    )
    return result.stdout.strip()


def verify_cowrie(port, offset):
    for _ in range(20):

        with LOG.open("rb") as file:
            file.seek(offset)

            for line in file:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue

                if (
                    event.get("eventid") == "cowrie.session.connect"
                    and event.get("src_ip") == "10.0.0.1"
                    and event.get("src_port") == port
                    and event.get("dst_ip") == "10.0.0.3"
                    and event.get("dst_port") == 2222
                ):
                    return True

        time.sleep(0.1)

    return False


redirect_test = """
import socket
import sys

port = int(sys.argv[1])

with socket.create_connection(
    ("10.0.0.2", 22),
    timeout=5,
    source_address=("10.0.0.1", port)
) as sock:
    print(sock.makefile("rb").readline(256).decode().strip())
"""


normal_test = """
import http.client
import sys

port = int(sys.argv[1])

connection = http.client.HTTPConnection(
    "10.0.0.2", 22,
    timeout=5,
    source_address=("10.0.0.1", port)
)

connection.request("GET", "/")
response = connection.getresponse()

print(response.read().decode().strip())

connection.close()
"""


FIELDS = [
    "trial",
    "redirected_source_port",
    "normal_source_port",
    "installation_time_ms",
    "cowrie_banner_received",
    "cowrie_log_verified",
    "normal_traffic_forwarded",
    "rules_removed",
    "status",
    "error"
]


with OUTPUT.open("w", newline="") as file:

    writer = csv.DictWriter(file, fieldnames=FIELDS)
    writer.writeheader()

    for trial in range(1, TRIALS + 1):

        port = 25000 + trial
        normal_port = 25100 + trial

        installed = False
        removed = False
        banner_ok = False
        log_ok = False
        normal_ok = False
        installation_time = ""
        error = ""

        print(f"\nTrial {trial}", flush=True)

        try:
            offset = LOG.stat().st_size

            output = run_controller("add", port)
            installed = True

            print(output)

            match = re.search(
                r"Redirection installation time:\s*([\d.]+)",
                output
            )

            if match:
                installation_time = match.group(1)

            banner = run_h1(redirect_test, port)
            banner_ok = banner.startswith("SSH-2.0-")

            log_ok = verify_cowrie(port, offset)

            normal = run_h1(normal_test, normal_port)
            normal_ok = normal == "H2_REAL_DESTINATION"

        except Exception as exc:
            error = str(exc)

        finally:
            if installed:
                try:
                    run_controller("remove", port)
                    removed = True
                except Exception as exc:
                    error += f" Cleanup error: {exc}"

        success = (
            banner_ok and log_ok and normal_ok
            and removed and not error
        )

        row = {
            "trial": trial,
            "redirected_source_port": port,
            "normal_source_port": normal_port,
            "installation_time_ms": installation_time,
            "cowrie_banner_received": banner_ok,
            "cowrie_log_verified": log_ok,
            "normal_traffic_forwarded": normal_ok,
            "rules_removed": removed,
            "status": "SUCCESS" if success else "FAILED",
            "error": error
        }

        writer.writerow(row)
        file.flush()

        print(f"Cowrie banner: {banner_ok}")
        print(f"Cowrie log: {log_ok}")
        print(f"Normal forwarding: {normal_ok}")
        print(f"Rules removed: {removed}")
        print(f"Status: {row['status']}", flush=True)

        if installed and not removed:
            break

        time.sleep(1)

print(f"\nResults saved to: {OUTPUT}")
