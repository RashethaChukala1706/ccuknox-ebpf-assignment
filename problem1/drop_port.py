#!/usr/bin/env python3
"""Drop incoming IPv4 TCP packets by destination port using XDP + a BPF map."""
import argparse
import signal
import sys
import time
from bcc import BPF

BPF_PROGRAM = r"""
#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/tcp.h>
#include <uapi/linux/in.h>

BPF_ARRAY(blocked_port, u16, 1);

int drop_tcp_port(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    /* This minimal demo handles untagged Ethernet IPv4 only. */
    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;
    if (ip->version != 4 || ip->ihl < 5)
        return XDP_PASS;
    if (ip->protocol != IPPROTO_TCP)
        return XDP_PASS;

    struct tcphdr *tcp = (void *)ip + (ip->ihl * 4);
    if ((void *)(tcp + 1) > data_end)
        return XDP_PASS;

    u32 key = 0;
    u16 *port = blocked_port.lookup(&key);
    if (!port)
        return XDP_PASS;

    if (bpf_ntohs(tcp->dest) == *port)
        return XDP_DROP;

    return XDP_PASS;
}
"""

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True, help="network interface, e.g. eth0")
    parser.add_argument("--port", type=int, default=4040, help="TCP destination port to drop (default: 4040)")
    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")

    b = BPF(text=BPF_PROGRAM)
    fn = b.load_func("drop_tcp_port", BPF.XDP)
    b.attach_xdp(args.interface, fn)

    # The map value is a 16-bit host-order port; userspace can update it at runtime.
    b["blocked_port"][0] = args.port
    print(f"XDP attached to {args.interface}; dropping incoming IPv4 TCP dst port {args.port}.")
    print("Change the port with --port when restarting; Ctrl+C detaches XDP.")

    def cleanup(_sig=None, _frame=None):
        try:
            b.remove_xdp(args.interface)
        finally:
            print("\\nXDP detached.")
            sys.exit(0)

    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)
    while True:
        time.sleep(1)

if __name__ == "__main__":
    main()
