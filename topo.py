from time import sleep

from mininet.net import Mininet
from mininet.cli import CLI
from mininet.topo import Topo
from mininet.node import Switch


class P4Switch(Switch):

    def __init__(
        self,
        name,
        json_path="build/mtd.json",
        thrift_port=9090,
        device_id=0,
        **kwargs
    ):
        super().__init__(name, **kwargs)
        self.json_path = json_path
        self.thrift_port = thrift_port
        self.device_id = device_id

    def start(self, controllers):

        args = [
            "simple_switch",
            "--device-id", str(self.device_id),
            "--thrift-port", str(self.thrift_port)
        ]

        port = 1

        for intf in self.intfNames():
            if intf != "lo":
                args += ["-i", f"{port}@{intf}"]
                port += 1

        args.append(self.json_path)

        log_path = f"/tmp/{self.name}.log"

        self.cmd(
            " ".join(args) +
            f" > {log_path} 2>&1 &"
        )

        sleep(1)

    def stop(self):
        self.cmd("kill %simple_switch")
        super().stop()


class MTDTopo(Topo):

    def build(self):

        s1 = self.addSwitch(
            "s1", cls=P4Switch,
            thrift_port=9090, device_id=0
        )

        s2 = self.addSwitch(
            "s2", cls=P4Switch,
            thrift_port=9091, device_id=1
        )

        s3 = self.addSwitch(
            "s3", cls=P4Switch,
            thrift_port=9092, device_id=2
        )

        s4 = self.addSwitch(
            "s4", cls=P4Switch,
            thrift_port=9093, device_id=3
        )

        h1 = self.addHost(
            "h1",
            ip="10.0.0.1/24",
            mac="00:00:00:00:00:01"
        )

        h2 = self.addHost(
            "h2",
            ip="10.0.0.2/24",
            mac="00:00:00:00:00:02"
        )

        self.addLink(h1, s1)
        self.addLink(s1, s2)
        self.addLink(s1, s3)
        self.addLink(s2, s4)
        self.addLink(s3, s4)
        self.addLink(s4, h2)


def push_rule(thrift_port, rule):

    cmd = f'simple_switch_CLI --thrift-port {thrift_port}'

    output = MTDTopo.net.getNodeByName(
        f"s{thrift_port - 9089}"
    ).cmd(
        f'echo "{rule}" | {cmd}'
    )

    print(output)


if __name__ == "__main__":

    topo = MTDTopo()

    net = Mininet(
        topo=topo,
        controller=None
    )

    MTDTopo.net = net

    net.start()

    sleep(2)

    # Static ARP
    h1 = net.get("h1")
    h2 = net.get("h2")

    h1.cmd(
        "arp -s 10.0.0.2 00:00:00:00:00:02"
    )

    h2.cmd(
        "arp -s 10.0.0.1 00:00:00:00:00:01"
    )

    # -------------------------------
    # Initial Path A
    #
    # h1 -> s1 -> s2 -> s4 -> h2
    # -------------------------------

    path_a_rules = {
        9090: [
            "table_add MyIngress.ipv4_lpm MyIngress.ipv4_forward 10.0.0.2/32 => 2",
            "table_add MyIngress.ipv4_lpm MyIngress.ipv4_forward 10.0.0.1/32 => 1",
        ],

        9091: [
            "table_add MyIngress.ipv4_lpm MyIngress.ipv4_forward 10.0.0.2/32 => 2",
            "table_add MyIngress.ipv4_lpm MyIngress.ipv4_forward 10.0.0.1/32 => 1",
        ],

        9093: [
            "table_add MyIngress.ipv4_lpm MyIngress.ipv4_forward 10.0.0.2/32 => 3",
            "table_add MyIngress.ipv4_lpm MyIngress.ipv4_forward 10.0.0.1/32 => 1",
        ],
    }

    for thrift_port, rules in path_a_rules.items():

        switch_number = thrift_port - 9089
        switch = net.get(f"s{switch_number}")

        for rule in rules:
            result = switch.cmd(
                f'echo "{rule}" | '
                f'simple_switch_CLI --thrift-port {thrift_port}'
            )

            print(result)

    # Prepare Path B switches
    path_b_rules = {
        9092: [
            "table_add MyIngress.ipv4_lpm MyIngress.ipv4_forward 10.0.0.2/32 => 2",
            "table_add MyIngress.ipv4_lpm MyIngress.ipv4_forward 10.0.0.1/32 => 1",
        ]
    }

    switch = net.get("s3")

    for rule in path_b_rules[9092]:
        result = switch.cmd(
            f'echo "{rule}" | '
            'simple_switch_CLI --thrift-port 9092'
        )

        print(result)

    print()
    print("*** MTD topology started.")
    print("*** Initial Path A:")
    print("*** h1 -> s1 -> s2 -> s4 -> h2")
    print("*** Path B:")
    print("*** h1 -> s1 -> s3 -> s4 -> h2")

    CLI(net)

    net.stop()