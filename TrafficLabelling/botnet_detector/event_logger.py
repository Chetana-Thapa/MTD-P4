
import json
import uuid
from pathlib import Path
from datetime import datetime, timezone


PROJECT_DIR = Path(__file__).resolve().parents[2]

LOG_DIR = PROJECT_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

LOG_FILE = LOG_DIR / "detection_events.jsonl"


def log_detection(df):

    with LOG_FILE.open("a", encoding="utf-8") as file:

        for record in df.to_dict(orient="records"):

            event = {
                "event_id": str(uuid.uuid4()),
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat(),
                "event_type": "flow_classification",
                **record
            }

            file.write(
                json.dumps(event) + "\n"
            )

    print("Detection event saved.", flush=True)
