import subprocess
import sys
import time

THRIFT_PORT = 9090
TABLE = "MyIngress.ipv4_lpm"
HOST1 = "10.0.0.1/32"
HOST2 = "10.0.0.2/32"

def run_cli(command):
    result = subprocess.run(
        ["simple_switch_CLI", "--thrift-port", str(THRIFT_PORT)],
        input=command + "\n",
        text=True,
        capture_output=True
    )

    output = result.stdout + result.stderr
    print(output)

    if result.returncode != 0 or "Invalid table operation" in output:
        raise RuntimeError("Switch command failed")

def switch_path(path):
    if path == "A":
        port = 2
    elif path == "B":
        port = 3
    else:
        raise ValueError("Path must be A or B")

    print(f"=== Switching to Path {path} ===")
    start = time.perf_counter()

    run_cli(f"table_clear {TABLE}")
    run_cli(f"table_add {TABLE} MyIngress.ipv4_forward {HOST2} => {port}")
    run_cli(f"table_add {TABLE} MyIngress.ipv4_forward {HOST1} => 1")

    elapsed_ms = (time.perf_counter() - start) * 1000

    print(f"=== Path {path} successfully installed ===")
    print(f"Controller execution time: {elapsed_ms:.3f} ms")

if __name__ == "__main__":
    target = sys.argv[1].upper() if len(sys.argv) > 1 else "B"
    switch_path(target)
