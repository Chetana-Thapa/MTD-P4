"""
controller.py

This topology does not use an active SDN/P4Runtime controller.
Forwarding rules are static and are pushed once via simple_switch_CLI
using commands.txt, directly from topo.py after the switch starts.
"""

import subprocess


def push_static_rules(thrift_port=9090, commands_file='commands.txt'):
    cmd = ['simple_switch_CLI', '--thrift-port', str(thrift_port)]
    with open(commands_file, 'r') as f:
        proc = subprocess.Popen(cmd, stdin=f, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        stdout, _ = proc.communicate()
    
    output = stdout.decode('utf-8') if isinstance(stdout, bytes) else stdout
    print(output)
    return output


if __name__ == '__main__':
    push_static_rules()