
import json
import re
import subprocess
import sys
import time

from pathlib import Path
from datetime import datetime, timezone


PROJECT_DIR = Path(__file__).resolve().parent

CONTROLLER = PROJECT_DIR / "controller.py"

LOG_DIR = PROJECT_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

MTD_LOG = LOG_DIR / "mtd_events.jsonl"

COOLDOWN = 30
last_activation = None


def get_current_path():

    result = subprocess.run(
        [
            "simple_switch_CLI",
            "--thrift-port",
            "9090"
        ],
        input="table_dump MyIngress.ipv4_lpm\n",
        capture_output=True,
        text=True,
        timeout=10
    )

    if result.returncode != 0:
        raise RuntimeError("Cannot read forwarding table")

    match = re.search(
        r"0a000002/32\s+Action entry:\s+"
        r"MyIngress\.ipv4_forward\s+-\s+(02|03)\b",
        result.stdout
    )

    if not match:
        raise RuntimeError("Current path could not be verified")

    return "A" if match.group(1) == "02" else "B"


def already_processed(event_id):

    if not MTD_LOG.exists():
        return False

    with MTD_LOG.open("r", encoding="utf-8") as file:

        for line in file:

            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue

            if record.get("detection_event_id") == event_id:
                return True

    return False


def save_mtd_event(event):

    with MTD_LOG.open("a", encoding="utf-8") as file:

        file.write(json.dumps(event) + "\n")


def activate_mtd(event):

    global last_activation

    if event.get("Classification") != "SUSPICIOUS":
        print("[MTD] Not required")
        return

    event_id = event.get("event_id")

    if not event_id:
        print("[MTD] Missing event ID")
        return

    if already_processed(event_id):
        print("[MTD] Event already processed")
        return

    now = time.monotonic()

    if last_activation is not None:

        if now - last_activation < COOLDOWN:
            print("[MTD] Cooldown active")
            return

    last_activation = now

    record = {
        "detection_event_id": event_id,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "event_type": "mtd_activation",
        "test_mode": event.get("test_mode", False)
    }

    try:

        current = get_current_path()

        target = "B" if current == "A" else "A"

        record["previous_path"] = current
        record["target_path"] = target

        print("[MTD] Current path:", current)
        print("[MTD] Target path:", target)

        start = time.perf_counter()

        result = subprocess.run(
            [
                sys.executable,
                str(CONTROLLER),
                target
            ],
            capture_output=True,
            text=True,
            timeout=20
        )

        print(result.stdout)

        if result.stderr:
            print(result.stderr)

        record["execution_time_ms"] = round(
            (time.perf_counter() - start) * 1000,
            3
        )

        if result.returncode != 0:
            raise RuntimeError("Controller execution failed")

        actual_path = get_current_path()

        record["verified_path"] = actual_path

        if actual_path != target:
            raise RuntimeError("Path verification failed")

        record["status"] = "SUCCESS"

        print("[MTD] Verified path:", actual_path)

    except Exception as error:

        record["status"] = "FAILED"
        record["error"] = str(error)

        print("[MTD ERROR]", error)

    save_mtd_event(record)
