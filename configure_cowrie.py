import configparser
from pathlib import Path

path = Path("/home/cowrie/honeypot/etc/cowrie.cfg")

cfg = configparser.ConfigParser(interpolation=None)

if not cfg.read(path):
    raise RuntimeError("Cowrie configuration not found.")

cfg["honeypot"]["hostname"] = "svr04"
cfg["honeypot"]["backend"] = "shell"

cfg["ssh"]["enabled"] = "true"
cfg["ssh"]["listen_endpoints"] = (
    "tcp:2222:interface=10.0.0.3"
)

cfg["ssh"]["forwarding"] = "false"
cfg["ssh"]["forward_redirect"] = "false"
cfg["ssh"]["forward_tunnel"] = "false"
cfg["ssh"]["sftp_enabled"] = "false"

cfg["telnet"]["enabled"] = "false"
cfg["output_jsonlog"]["enabled"] = "true"

with path.open("w") as file:
    cfg.write(file)

print("Cowrie configuration completed.")
