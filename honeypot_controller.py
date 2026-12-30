import re
import time

S1 = 9090

REDIRECT_TABLE = "MyIngress.honeypot_redirect"
REPLY_TABLE = "MyIngress.honeypot_reply"

REDIRECT_ACTION = "MyIngress.redirect_to_honeypot"
REPLY_ACTION = "MyIngress.restore_reply"


def find_entry(run_cli, table, key):
    output = run_cli(f"table_dump {table}", S1)

    if "TABLE ENTRIES" not in output:
        raise RuntimeError(f"Cannot read {table}")

    entries = re.split(
        r"Dumping entry (0x[0-9a-fA-F]+)",
        output
    )

    for i in range(1, len(entries), 2):
        handle = int(entries[i], 16)
        body = entries[i + 1]

        values = re.findall(
            r":\s+EXACT\s+([0-9a-fA-F]+)",
            body
        )

        actual_key = tuple(
            int(value, 16) for value in values
        )

        if actual_key == key:
            return handle

    return None


def flow_keys(source_port):
    forward = (
        1, 0x0a000001, 0x0a000002,
        source_port, 22
    )

    reverse = (
        4, 0x0a000003, 0x0a000001,
        2222, source_port
    )

    return forward, reverse


def remove_entry(run_cli, table, key):
    handle = find_entry(run_cli, table, key)

    if handle is not None:
        run_cli(
            f"table_delete {table} {handle}", S1
        )

        if find_entry(run_cli, table, key) is not None:
            raise RuntimeError(
                f"Failed to remove entry from {table}"
            )


def add_redirect(run_cli, source_port):
    forward, reverse = flow_keys(source_port)

    if (
        find_entry(run_cli, REDIRECT_TABLE, forward)
        is not None
        or
        find_entry(run_cli, REPLY_TABLE, reverse)
        is not None
    ):
        raise RuntimeError(
            "Rules already exist for this source port."
        )

    start = time.perf_counter()

    try:
        run_cli(
            f"table_add {REPLY_TABLE} {REPLY_ACTION} "
            f"4 10.0.0.3 10.0.0.1 2222 {source_port} "
            f"=> 00:00:00:00:00:02 10.0.0.2 22 1",
            S1
        )

        if find_entry(run_cli, REPLY_TABLE, reverse) is None:
            raise RuntimeError("Reply rule installation failed.")

        run_cli(
            f"table_add {REDIRECT_TABLE} {REDIRECT_ACTION} "
            f"1 10.0.0.1 10.0.0.2 {source_port} 22 "
            f"=> 00:00:00:00:00:03 10.0.0.3 2222 4",
            S1
        )

        if find_entry(run_cli, REDIRECT_TABLE, forward) is None:
            raise RuntimeError("Redirect rule installation failed.")

    except Exception:
        print("Installation failed. Attempting rollback.")

        remove_entry(run_cli, REDIRECT_TABLE, forward)
        remove_entry(run_cli, REPLY_TABLE, reverse)

        raise

    elapsed = (time.perf_counter() - start) * 1000

    print("=== Honeypot redirection installed ===")
    print(f"Source: 10.0.0.1:{source_port}")
    print("Original destination: 10.0.0.2:22")
    print("Honeypot destination: 10.0.0.3:2222")
    print(f"Redirection installation time: {elapsed:.3f} ms")


def remove_redirect(run_cli, source_port):
    forward, reverse = flow_keys(source_port)

    remove_entry(run_cli, REDIRECT_TABLE, forward)
    remove_entry(run_cli, REPLY_TABLE, reverse)

    print("=== Honeypot redirection removed ===")
    print(f"Source port: {source_port}")


def redirect_status(run_cli, source_port):
    forward, reverse = flow_keys(source_port)

    f = find_entry(run_cli, REDIRECT_TABLE, forward)
    r = find_entry(run_cli, REPLY_TABLE, reverse)

    print(f"Source port: {source_port}")
    print(f"Forward rule handle: {f}")
    print(f"Reverse rule handle: {r}")


def manage_redirect(run_cli, args):
    if len(args) != 2:
        raise ValueError(
            "Usage: redirect add|remove|status SOURCE_PORT"
        )

    operation = args[0].lower()
    source_port = int(args[1])

    if not 1024 <= source_port <= 65535:
        raise ValueError("Invalid lab source port.")

    if operation == "add":
        add_redirect(run_cli, source_port)

    elif operation == "remove":
        remove_redirect(run_cli, source_port)

    elif operation == "status":
        redirect_status(run_cli, source_port)

    else:
        raise ValueError("Unknown redirection operation.")
