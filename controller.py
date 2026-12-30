import subprocess
import sys
import time
import re
from honeypot_controller import manage_redirect

S1 = 9090
S4 = 9093

TABLE = "MyIngress.ipv4_lpm"
ACTION = "MyIngress.ipv4_forward"

HOST1 = "10.0.0.1/32"
HOST2 = "10.0.0.2/32"


def run_cli(command, thrift_port=S1):
    result = subprocess.run(
        ["simple_switch_CLI",
         "--thrift-port", str(thrift_port)],
        input=command + "\n",
        text=True,
        capture_output=True,
        timeout=10
    )

    output = result.stdout + result.stderr

    errors = [
        "invalid table operation",
        "invalid command",
        "invalid action",
        "invalid table name",
        "error:",
        "could not connect"
    ]

    if result.returncode != 0 or any(
        error in output.lower() for error in errors
    ):
        raise RuntimeError(output)

    return output


def get_entry(thrift_port, destination):
    output = run_cli(
        f"table_dump {TABLE}", thrift_port
    )

    ip = destination.split("/")[0]
    match_key = bytes(
        int(part) for part in ip.split(".")
    ).hex()

    entries = re.split(
        r"Dumping entry (0x[0-9a-fA-F]+)",
        output
    )

    for i in range(1, len(entries), 2):
        handle = int(entries[i], 16)
        body = entries[i + 1]

        match = re.search(
            rf"LPM\s+{match_key}/32\b",
            body, re.IGNORECASE
        )

        if match:
            action = re.search(
                r"MyIngress\.ipv4_forward\s+-\s+([0-9a-fA-F]+)",
                body
            )

            if action:
                return handle, int(action.group(1), 16)

    raise RuntimeError(
        f"Forwarding entry not found: "
        f"{destination} on switch {thrift_port}"
    )


def modify_entry(thrift_port, destination, port):
    handle, old_port = get_entry(
        thrift_port, destination
    )

    if old_port == port:
        return

    run_cli(
        f"table_modify {TABLE} {ACTION} "
        f"{handle} {port}",
        thrift_port
    )

    _, actual_port = get_entry(
        thrift_port, destination
    )

    if actual_port != port:
        raise RuntimeError(
            f"Forwarding verification failed: "
            f"{destination}"
        )


def switch_path(path):
    path = path.upper()

    paths = {
        "A": (2, 1),
        "B": (3, 2)
    }

    if path not in paths:
        raise ValueError("Path must be A or B")

    s1_port, s4_port = paths[path]

    _, old_s1 = get_entry(S1, HOST2)
    _, old_s4 = get_entry(S4, HOST1)

    print(f"=== Switching to Path {path} ===")

    start = time.perf_counter()

    try:
        modify_entry(S4, HOST1, s4_port)
        modify_entry(S1, HOST2, s1_port)

    except Exception:
        print("Switching failed. Attempting rollback.")

        for switch, host, port in [
            (S1, HOST2, old_s1),
            (S4, HOST1, old_s4)
        ]:
            try:
                modify_entry(switch, host, port)
            except Exception as error:
                print(f"Rollback error: {error}")

        raise

    elapsed_ms = (
        time.perf_counter() - start
    ) * 1000

    print(f"=== Path {path} successfully installed ===")
    print(f"S1 forwarding port: {s1_port}")
    print(f"S4 reverse port: {s4_port}")
    print(
        f"Controller execution time: "
        f"{elapsed_ms:.3f} ms"
    )


if __name__ == "__main__":
    try:
        target = (
            sys.argv[1].upper()
            if len(sys.argv) > 1
            else "B"
        )

        if target == "REDIRECT":
            manage_redirect(run_cli, sys.argv[2:])
        else:
            switch_path(target)

    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(1)
