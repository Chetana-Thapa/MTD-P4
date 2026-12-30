

import json
import time
import argparse

from pathlib import Path
from mtd_action import activate_mtd


PROJECT_DIR = Path(__file__).resolve().parent

EVENT_FILE = (
    PROJECT_DIR
    / "logs"
    / "detection_events.jsonl"
)


def process_event(event, apply=False, allow_test=False):

    classification = event.get("Classification")

    source = event.get("Source IP")
    destination = event.get("Destination IP")

    print("\n======================================")
    print("DETECTION EVENT RECEIVED")
    print("======================================")

    print("Event ID:", event.get("event_id"))
    print("Source:", source)
    print("Destination:", destination)
    print("Classification:", classification)

    if classification == "SUSPICIOUS":

        print("[ALERT] Suspicious traffic detected.")

        if not apply:

            print("[DRY RUN] MTD activation requested.")

        elif allow_test:

            if event.get("test_mode") is True:

                activate_mtd(event)

            else:

                print("[MTD] Non-test event ignored.")

        elif (
            event.get("event_type")
            == "flow_classification"
            and not event.get("test_mode")
        ):

            activate_mtd(event)

        else:

            print("[MTD] Unapproved event ignored.")

    elif classification == "NORMAL":

        print("[NORMAL] No MTD activation required.")

    else:

        print("[WARNING] Unknown classification ignored.")

    print("======================================", flush=True)


def read_events(
    event_file,
    once,
    apply=False,
    allow_test=False
):

    if not event_file.exists():

        print("Detection event file not found.")
        return

    print("Monitoring:", event_file)

    print(
        "Mode:",
        "APPLY" if apply else "DRY RUN"
    )

    with event_file.open("r", encoding="utf-8") as file:

        if not once:
            file.seek(0, 2)

        print("Event handler ready.", flush=True)

        while True:

            position = file.tell()
            line = file.readline()

            if not line:

                if once:
                    break

                time.sleep(0.5)
                continue

            if not line.endswith("\n"):

                file.seek(position)

                if once:
                    break

                time.sleep(0.5)
                continue

            try:

                event = json.loads(line)

                process_event(
                    event,
                    apply,
                    allow_test
                )

            except json.JSONDecodeError:

                print("[WARNING] Invalid JSON event.")


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--input",
        type=Path,
        default=EVENT_FILE
    )

    parser.add_argument(
        "--once",
        action="store_true"
    )

    parser.add_argument(
        "--apply",
        action="store_true"
    )

    parser.add_argument(
        "--allow-test",
        action="store_true"
    )

    args = parser.parse_args()

    if args.apply and args.once:

        parser.error(
            "Cannot activate MTD from historical events."
        )

    if args.allow_test:

        if args.input.resolve() == EVENT_FILE.resolve():

            parser.error(
                "Test events must use a separate input file."
            )

    try:

        read_events(
            args.input,
            args.once,
            args.apply,
            args.allow_test
        )

    except KeyboardInterrupt:

        print("\nMTD event handler stopped.")


if __name__ == "__main__":

    main()
