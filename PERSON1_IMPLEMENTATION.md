# MTD and Honeypot Implementation

## Overview

This module implements a programmable network defense mechanism
using P4, BMv2, Mininet, Python and the Cowrie SSH honeypot.

The network supports bidirectional MTD path switching and selective
redirection of designated TCP connections to an isolated honeypot.

## Network Architecture

Hosts:

- H1: 10.0.0.1 - Client
- H2: 10.0.0.2 - Real destination
- H3: 10.0.0.3 - Cowrie honeypot on TCP port 2222

Paths:

- Path A: H1 -> S1 -> S2 -> S4 -> H2
- Path B: H1 -> S1 -> S3 -> S4 -> H2
- Honeypot path: H1 -> S1 -> H3

The controller updates S1 and S4 forwarding entries without
clearing the complete IPv4 forwarding table.

## Honeypot Isolation

Cowrie runs as a non-root user inside H3's Mininet network
namespace.

IPv4 and IPv6 firewall policies deny traffic by default.

Only SSH connections from H1 to H3 port 2222 and corresponding
established response traffic are permitted on the lab interface.

SSH forwarding, tunneling, SFTP and Telnet are disabled.

Cowrie uses an emulated shell backend.

## P4 Tables

- MyIngress.ipv4_lpm
- MyIngress.honeypot_redirect
- MyIngress.honeypot_reply

Redirection uses exact matching on ingress port, IP addresses
and TCP source and destination ports.

The reverse rule restores the original destination identity
for the selected connection's response packets.

TCP and IPv4 checksums are adjusted appropriately.

## Controller Interface

Switch to Path A:

    python3 controller.py A

Switch to Path B:

    python3 controller.py B

Install redirection for a selected lab source port:

    python3 controller.py redirect add 40000

Check redirection:

    python3 controller.py redirect status 40000

Remove redirection after the connection ends:

    python3 controller.py redirect remove 40000

Current redirection policy is restricted to new TCP connections
from H1 to H2 on destination port 22.

## Environment

- Ubuntu 24.04
- Docker
- Python 3.12
- Mininet
- BMv2
- P4 compiler version 1.2.5.20
- Cowrie 3.1.14

The Dockerfile includes required networking tools,
Python Thrift and pinned Cowrie dependencies.

## Startup

Build the Docker image:

    docker build -f Dockerfile.p4mininet -t mtd-p4mininet:person1 .

Create a privileged Docker lab container without external Docker
network connectivity and bind-mount the project at /project.

Inside the container:

    cd /project
    python3 topo.py

Open a second shell in the same container for controller commands.

## Experimental Results

### MTD Switching

- Trials: 10
- Successful switches: 10
- Average controller execution time: 606.127 ms
- Average total process execution time: 870.744 ms
- Minimum controller time: 449.171 ms
- Maximum controller time: 1447.190 ms
- Packets transmitted: 400
- Packets received: 400
- Observed packet loss: 0 percent
- Average round-trip latency: 4.828 ms

### Honeypot Redirection

- Selected test connections redirected: 10/10
- Nonmatching connections preserved: 10/10
- Cowrie connection logs verified: 10/10
- Successful rule removal: 10/10
- Average rule installation time: 379.221 ms
- Minimum installation time: 318.735 ms
- Maximum installation time: 533.806 ms

### Steady-State Network Performance

Five trials were conducted on each path.

Path A:

- Average RTT: 5.049 ms
- Average sender throughput: 20.800 Mbps
- Average receiver throughput: 18.863 Mbps

Path B:

- Average RTT: 4.844 ms
- Average sender throughput: 20.277 Mbps
- Average receiver throughput: 18.260 Mbps

Both paths recorded zero observed ICMP packet loss and
zero TCP retransmissions in these trials.

## Experimental Files

- experiment_person1.py
- experiment_redirect.py
- experiment_performance.py
- person1_results/

## Cowrie Logs

Location inside the Docker container:

    /home/cowrie/honeypot/var/log/cowrie/cowrie.json

The JSON log includes session identifiers, source and destination
addresses, authentication events, commands and session duration.

Raw logs may contain credentials and must not be publicly committed.

## Integration with Other Modules

Person 2 will supply real-time detection alerts to the controller.

Person 3 will collect detection events, MTD events and Cowrie logs
for dashboard visualization and feedback.

The detector and dashboard integration interfaces still require
coordination and implementation.

## Limitations

- Experiments use emulated software switches within Docker.
- Mininet reports a resource-limit warning.
- Isolation is network-level, not a separate filesystem boundary.
- The privileged container is intended only for controlled lab use.
- Redirection is designed for designated new SSH connections.
- Existing authenticated TCP sessions are not migrated.
- Detector accuracy is not measured by these redirection tests.
- Controller timing includes control-plane verification overhead.
- Zero sampled packet loss does not prove zero interruption.
- Throughput was measured under steady-state forwarding.
- The final real-time detection and dashboard integrations remain
  future system-integration work.
