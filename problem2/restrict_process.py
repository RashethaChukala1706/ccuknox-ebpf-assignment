
#!/usr/bin/env python3
"""Restrict TCP connect() destination ports for one process in a cgroup v2."""

import argparse
import os
import re
import signal
import sys
from bcc import BPF

BPF_PROGRAM = r"""
#include <uapi/linux/bpf.h>
#include <uapi/linux/in.h>

#define TASK_COMM_LEN 16
#define TARGET_COMM "myprocess"
#define ALLOWED_PORT 4040

static __always_inline int enforce(struct bpf_sock_addr *ctx)
{
    char comm[TASK_COMM_LEN] = {};
    char target[TASK_COMM_LEN] = {};

    /* Copy the target process name into a zero-padded buffer. */
    __builtin_memcpy(target, TARGET_COMM, sizeof(TARGET_COMM));

    /* Get the current process name. */
    bpf_get_current_comm(comm, sizeof(comm));

    /* Allow other processes without applying the restriction. */
    if (__builtin_memcmp(comm, target, TASK_COMM_LEN) != 0)
        return 1;

    /* user_port is in network byte order. */
    if (bpf_ntohs(ctx->user_port) == ALLOWED_PORT)
        return 1;

    /* Deny connections to all other TCP destination ports. */
    return 0;
}

int allow_process_port4(struct bpf_sock_addr *ctx)
{
    return enforce(ctx);
}

int allow_process_port6(struct bpf_sock_addr *ctx)
{
    return enforce(ctx);
}
"""

def main():
    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument(
        "--cgroup",
        required=True,
        help="Path to a cgroup v2 directory"
    )

    parser.add_argument(
        "--process",
        default="myprocess",
        help="Linux process comm name (default: myprocess)"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=4040,
        help="Allowed TCP destination port (default: 4040)"
    )

    args = parser.parse_args()

    # Validate port number.
    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535")

    # Validate process name.
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", args.process):
        parser.error(
            "Process name must contain 1-15 safe ASCII characters"
        )

    # Validate cgroup v2 directory.
    if not os.path.isdir(args.cgroup):
        parser.error("Cgroup directory does not exist")

    if not os.path.exists("/sys/fs/cgroup/cgroup.controllers"):
        parser.error("Cgroup v2 is not mounted at /sys/fs/cgroup")

    # Configure process name and allowed port.
    program = BPF_PROGRAM.replace(
        '"myprocess"',
        '"' + args.process + '"'
    )

    program = program.replace(
        "#define ALLOWED_PORT 4040",
        f"#define ALLOWED_PORT {args.port}"
    )

    # Load eBPF program.
    b = BPF(text=program)

    cgroup_fd = os.open(args.cgroup, os.O_RDONLY)
    attached = []

    try:
        # Load IPv4 connect hook.
        fn4 = b.load_func(
            "allow_process_port4",
            BPF.CGROUP_SOCK_ADDR,
            attach_type=BPF.CGROUP_INET4_CONNECT
        )

        # Load IPv6 connect hook.
        fn6 = b.load_func(
            "allow_process_port6",
            BPF.CGROUP_SOCK_ADDR,
            attach_type=BPF.CGROUP_INET6_CONNECT
        )

        # Attach IPv4 program.
        BPF.attach_func(
            fn4,
            cgroup_fd,
            BPF.CGROUP_INET4_CONNECT
        )

        attached.append((fn4, BPF.CGROUP_INET4_CONNECT))

        # Attach IPv6 program.
        BPF.attach_func(
            fn6,
            cgroup_fd,
            BPF.CGROUP_INET6_CONNECT
        )

        attached.append((fn6, BPF.CGROUP_INET6_CONNECT))

        print(
            f"Attached to {args.cgroup}: "
            f"process '{args.process}' may connect only "
            f"to TCP port {args.port}."
        )

        print(
            "Move the target process into this cgroup "
            "before it creates connections."
        )

        print("Press Ctrl+C to detach.")

        signal.pause()

    except KeyboardInterrupt:
        print("\nStopping eBPF programs...")

    finally:
        # Detach programs in reverse attachment order.
        for fn, attach_type in reversed(attached):
            try:
                BPF.detach_func(
                    fn,
                    cgroup_fd,
                    attach_type
                )
            except Exception as exc:
                print(
                    f"Warning: detach failed: {exc}",
                    file=sys.stderr
                )

        os.close(cgroup_fd)
        print("Cgroup programs detached.")


if __name__ == "__main__":
    main()
