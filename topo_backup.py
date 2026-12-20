import os
import subprocess
from time import sleep
from mininet.net import Mininet
from mininet.cli import CLI
from mininet.topo import Topo
from mininet.node import Switch


class P4Switch(Switch):
    """Custom Switch class to execute the simple_switch (BMv2) binary"""

    def __init__(self, name, json_path='build/mtd.json', thrift_port=9090, **kwargs):
        Switch.__init__(self, name, **kwargs)
        self.json_path = json_path
        self.thrift_port = thrift_port

    def start(self, controllers):
        args = [
            'simple_switch',
            '--thrift-port', str(self.thrift_port),
            '-i', '1@{}-eth1'.format(self.name),
            '-i', '2@{}-eth2'.format(self.name),
            '-i', '3@{}-eth3'.format(self.name),
            self.json_path
        ]
        log_path = '/tmp/{}.log'.format(self.name)
        self.cmd(' '.join(args) + ' > {} 2>&1 &'.format(log_path))

        sleep(1)

        pid_check = self.cmd('pgrep -f "simple_switch.*{}"'.format(self.thrift_port))
        if not pid_check.strip():
            print("*** WARNING: simple_switch failed to start for {}. "
                  "Check {} for details.".format(self.name, log_path))

    def stop(self):
        self.cmd('kill %simple_switch')
        Switch.stop(self)


class SingleSwitchTopo(Topo):
    def build(self):
        s1 = self.addSwitch('s1', cls=P4Switch)
        h1 = self.addHost('h1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        h2 = self.addHost('h2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        h3 = self.addHost('h3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')

        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s1)


if __name__ == '__main__':
    topo = SingleSwitchTopo()
    net = Mininet(topo=topo, controller=None)
    net.start()

    s1 = net.get('s1')

    sleep(2)

    result = s1.cmd('simple_switch_CLI --thrift-port 9090 < commands.txt')
    print(result)

    h1, h2, h3 = net.get('h1', 'h2', 'h3')
    h1.cmd('arp -s 10.0.0.2 00:00:00:00:00:02')
    h1.cmd('arp -s 10.0.0.3 00:00:00:00:00:03')
    h2.cmd('arp -s 10.0.0.1 00:00:00:00:00:01')
    h2.cmd('arp -s 10.0.0.3 00:00:00:00:00:03')
    h3.cmd('arp -s 10.0.0.1 00:00:00:00:00:01')
    h3.cmd('arp -s 10.0.0.2 00:00:00:00:00:02')

    print("*** Mininet network running with BMv2 P4 Switch.")
    CLI(net)
    net.stop()