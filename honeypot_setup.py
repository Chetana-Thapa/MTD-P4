from pathlib import Path
from time import sleep
import configparser

COWRIE_HOME = "/home/cowrie/honeypot"
COWRIE_IP = "10.0.0.3"
COWRIE_PORT = 2222
CLIENT_IP = "10.0.0.1"


def execute(node, *args):
    out, err, status = node.pexec(list(args))

    if status != 0:
        raise RuntimeError(
            f"{node.name}: {args} failed: {err}"
        )

    if isinstance(out, bytes):
        out = out.decode(errors="replace")

    return out


def configure_offloading(net):
    for name in ("h1", "h2", "h3"):
        host = net.get(name)

        execute(
            host, "ethtool", "-K",
            f"{name}-eth0", "tx", "off"
        )

    print("*** Host checksum offloading disabled.")


def configure_firewall(h3):
    if h3.name != "h3" or h3.IP() != COWRIE_IP:
        raise RuntimeError("Incorrect honeypot host.")

    for tool in ("iptables", "ip6tables"):
        for chain in ("INPUT", "OUTPUT", "FORWARD"):
            execute(h3, tool, "-P", chain, "DROP")

        execute(h3, tool, "-F")

        execute(
            h3, tool, "-A", "INPUT",
            "-i", "lo", "-j", "ACCEPT"
        )

        execute(
            h3, tool, "-A", "OUTPUT",
            "-o", "lo", "-j", "ACCEPT"
        )

    execute(
        h3, "iptables", "-A", "INPUT",
        "-i", "h3-eth0",
        "-s", CLIENT_IP,
        "-p", "tcp", "--dport", str(COWRIE_PORT),
        "-m", "conntrack",
        "--ctstate", "NEW,ESTABLISHED",
        "-j", "ACCEPT"
    )

    execute(
        h3, "iptables", "-A", "OUTPUT",
        "-o", "h3-eth0",
        "-d", CLIENT_IP,
        "-p", "tcp", "--sport", str(COWRIE_PORT),
        "-m", "conntrack",
        "--ctstate", "ESTABLISHED",
        "-j", "ACCEPT"
    )

    print("*** H3 firewall configured.")


def validate_configuration():
    cfg = configparser.ConfigParser(interpolation=None)

    if not cfg.read(f"{COWRIE_HOME}/etc/cowrie.cfg"):
        raise RuntimeError("Cowrie configuration not found.")

    expected = f"tcp:{COWRIE_PORT}:interface={COWRIE_IP}"

    if cfg.get("ssh", "listen_endpoints") != expected:
        raise RuntimeError("Incorrect Cowrie listening address.")

    if cfg.get("honeypot", "backend") != "shell":
        raise RuntimeError("Unexpected Cowrie backend.")

    for key in ("forwarding", "forward_redirect",
                "forward_tunnel", "sftp_enabled"):
        if cfg.getboolean("ssh", key):
            raise RuntimeError(f"Unsafe SSH setting: {key}")

    if cfg.getboolean("telnet", "enabled"):
        raise RuntimeError("Telnet must remain disabled.")

    if not cfg.getboolean("output_jsonlog", "enabled"):
        raise RuntimeError("JSON logging must be enabled.")


def start_cowrie(h3):
    validate_configuration()

    execute(
        h3, "runuser", "-u", "cowrie", "--",
        "bash", "-c",
        f"cd {COWRIE_HOME} && "
        "source cowrie-env/bin/activate && "
        "cowrie start"
    )

    for _ in range(20):
        listeners = execute(h3, "ss", "-ltn")

        if f"{COWRIE_IP}:{COWRIE_PORT}" in listeners:
            print("*** Cowrie listening on 10.0.0.3:2222")
            return

        sleep(0.5)

    raise RuntimeError("Cowrie did not start listening.")


def stop_honeypot(h3):
    pidfile = Path(COWRIE_HOME) / "var/run/cowrie.pid"

    if not pidfile.exists():
        return

    pid = int(pidfile.read_text().strip())

    try:
        cowrie_ns = Path(f"/proc/{pid}/ns/net").readlink()
        host_ns = Path(f"/proc/{h3.pid}/ns/net").readlink()
    except FileNotFoundError:
        return

    if cowrie_ns != host_ns:
        raise RuntimeError("Cowrie is outside H3's namespace.")

    execute(
        h3, "runuser", "-u", "cowrie", "--",
        "bash", "-c",
        f"cd {COWRIE_HOME} && "
        "source cowrie-env/bin/activate && "
        "cowrie stop"
    )

    print("*** Cowrie stopped.")


def configure_honeypot(net):
    h3 = net.get("h3")

    configure_firewall(h3)
    configure_offloading(net)
    start_cowrie(h3)

    print("*** Honeypot integration ready.")
