import subprocess


def run_command(thrift_port, command):
    process = subprocess.run(
        ["simple_switch_CLI", "--thrift-port", str(thrift_port)],
        input=command + "\n",
        text=True,
        capture_output=True
    )

    print(process.stdout)

    if process.stderr:
        print(process.stderr)


def switch_to_path_b():
    print("=== MTD: Switching traffic to Path B ===")

    # s1: h2 traffic changes from s2 (port 2) to s3 (port 3)
    run_command(
        9090,
        "table_delete MyIngress.ipv4_lpm 0"
    )

    run_command(
        9090,
        "table_add MyIngress.ipv4_lpm MyIngress.ipv4_forward 10.0.0.2/32 => 3"
    )

    print("=== Path switched to B ===")


if __name__ == "__main__":
    switch_to_path_b()