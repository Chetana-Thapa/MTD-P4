#include <core.p4>
#include <v1model.p4>
#include "headers.p4"

const bit<16> TYPE_IPV4 = 0x0800;
const bit<8> PROTO_TCP = 6;

// Incremental transport checksum adjustment.
bit<16> adjust_tcp_checksum(
    in bit<16> old_checksum,
    in bit<32> old_ip,
    in bit<32> new_ip,
    in bit<16> old_port,
    in bit<16> new_port
) {
    bit<32> sum;

    sum = (bit<32>)(~old_checksum);

    sum = sum + (bit<32>)(~old_ip[31:16]);
    sum = sum + (bit<32>)(~old_ip[15:0]);

    sum = sum + (bit<32>)new_ip[31:16];
    sum = sum + (bit<32>)new_ip[15:0];

    sum = sum + (bit<32>)(~old_port);
    sum = sum + (bit<32>)new_port;

    sum = (sum & 32w0xffff) + (sum >> 16);
    sum = (sum & 32w0xffff) + (sum >> 16);

    return ~((bit<16>)sum);
}

parser MyParser(
    packet_in packet,
    out headers hdr,
    inout metadata meta,
    inout standard_metadata_t standard_metadata
) {
    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);

        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);

        transition select(
            hdr.ipv4.protocol,
            hdr.ipv4.ihl,
            hdr.ipv4.fragOffset,
            hdr.ipv4.flags[0:0]
        ) {
            (PROTO_TCP, 5, 0, 0): parse_tcp;
            default: accept;
        }
    }

    state parse_tcp {
        packet.extract(hdr.tcp);
        transition accept;
    }
}

control MyVerifyChecksum(
    inout headers hdr,
    inout metadata meta
) {
    apply { }
}

control MyIngress(
    inout headers hdr,
    inout metadata meta,
    inout standard_metadata_t standard_metadata
) {

    action drop() {
        mark_to_drop(standard_metadata);
    }

    action ipv4_forward(bit<9> port) {
        standard_metadata.egress_spec = port;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    action redirect_to_honeypot(
        bit<48> dst_mac,
        bit<32> dst_ip,
        bit<16> dst_port,
        bit<9> port
    ) {
        hdr.tcp.checksum = adjust_tcp_checksum(
            hdr.tcp.checksum,
            hdr.ipv4.dstAddr,
            dst_ip,
            hdr.tcp.dstPort,
            dst_port
        );

        hdr.ethernet.dstAddr = dst_mac;
        hdr.ipv4.dstAddr = dst_ip;
        hdr.tcp.dstPort = dst_port;

        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;

        standard_metadata.egress_spec = port;
        meta.redirected = 1;
    }

    action restore_reply(
        bit<48> src_mac,
        bit<32> src_ip,
        bit<16> src_port,
        bit<9> port
    ) {
        hdr.tcp.checksum = adjust_tcp_checksum(
            hdr.tcp.checksum,
            hdr.ipv4.srcAddr,
            src_ip,
            hdr.tcp.srcPort,
            src_port
        );

        hdr.ethernet.srcAddr = src_mac;
        hdr.ipv4.srcAddr = src_ip;
        hdr.tcp.srcPort = src_port;

        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;

        standard_metadata.egress_spec = port;
        meta.redirected = 1;
    }

    table honeypot_redirect {
        key = {
            standard_metadata.ingress_port: exact;
            hdr.ipv4.srcAddr: exact;
            hdr.ipv4.dstAddr: exact;
            hdr.tcp.srcPort: exact;
            hdr.tcp.dstPort: exact;
        }

        actions = {
            redirect_to_honeypot;
            NoAction;
        }

        size = 1024;
        default_action = NoAction();
    }

    table honeypot_reply {
        key = {
            standard_metadata.ingress_port: exact;
            hdr.ipv4.srcAddr: exact;
            hdr.ipv4.dstAddr: exact;
            hdr.tcp.srcPort: exact;
            hdr.tcp.dstPort: exact;
        }

        actions = {
            restore_reply;
            NoAction;
        }

        size = 1024;
        default_action = NoAction();
    }

    table ipv4_lpm {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }

        actions = {
            ipv4_forward;
            drop;
            NoAction;
        }

        size = 1024;
        default_action = drop();
    }

    apply {
        meta.redirected = 0;

        if (hdr.ipv4.isValid()) {

            if (hdr.tcp.isValid()) {
                honeypot_reply.apply();

                if (meta.redirected == 0) {
                    honeypot_redirect.apply();
                }
            }

            if (meta.redirected == 0) {
                ipv4_lpm.apply();
            }

        } else {
            drop();
        }
    }
}

control MyEgress(
    inout headers hdr,
    inout metadata meta,
    inout standard_metadata_t standard_metadata
) {
    apply { }
}

control MyComputeChecksum(
    inout headers hdr,
    inout metadata meta
) {
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            {
                hdr.ipv4.version,
                hdr.ipv4.ihl,
                hdr.ipv4.diffserv,
                hdr.ipv4.totalLen,
                hdr.ipv4.identification,
                hdr.ipv4.flags,
                hdr.ipv4.fragOffset,
                hdr.ipv4.ttl,
                hdr.ipv4.protocol,
                hdr.ipv4.srcAddr,
                hdr.ipv4.dstAddr
            },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16
        );
    }
}

control MyDeparser(
    packet_out packet,
    in headers hdr
) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
    }
}

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
