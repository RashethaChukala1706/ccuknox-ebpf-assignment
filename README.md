# AccuKnox eBPF Assignment

This repository contains starter implementations and explanations for all three problem statements.

## Important scope notes
- Problem 1 uses XDP to drop **incoming IPv4 TCP packets** whose destination port matches a userspace-configurable BPF map value. XDP runs at the network interface ingress hook; this implementation does not parse VLAN-tagged or IPv6 packets.
- Problem 2 uses cgroup `connect4` and `connect6` hooks to allow the named process to initiate TCP connections only to one destination port. This filters `connect()` attempts, not every packet direction or every socket operation. The process name is Linux `comm` (limited to 15 visible characters).
- These programs require Linux, root privileges, kernel eBPF support, and BCC. They are not runnable natively on Windows. Use an Ubuntu VM or Linux machine.

## Environment setup (Ubuntu)
```bash
sudo apt update
sudo apt install -y bpfcc-tools python3-bpfcc linux-headers-$(uname -r) iproute2 curl
```
Check that BCC imports:
```bash
sudo python3 -c 'from bcc import BPF; print("BCC ready")'
```

## Problem 1: drop TCP destination port
```bash
sudo python3 problem1/drop_port.py --interface eth0 --port 4040
```
Replace `eth0` with your interface (`ip link` shows interface names). The program attaches XDP and stays running. Press Ctrl+C to detach.

## Problem 2: restrict one process
Create/use a dedicated cgroup v2 directory and place the target process in it. Example:
```bash
sudo mkdir -p /sys/fs/cgroup/accuknox-demo
sudo python3 problem2/restrict_process.py \
  --cgroup /sys/fs/cgroup/accuknox-demo \
  --process myprocess --port 4040
```
In another terminal, start the target process inside that cgroup:
```bash
sudo bash -c 'echo $$ > /sys/fs/cgroup/accuknox-demo/cgroup.procs; exec ./myprocess'
```
The process must be placed in the cgroup before it makes connection attempts. The program restricts IPv4 and IPv6 TCP `connect()` calls for that process name within the selected cgroup.

## Testing and safety
Use a disposable Linux VM. XDP affects incoming traffic on the selected interface and can disrupt connectivity if configured incorrectly. Prefer a VM console rather than relying on SSH through the interface being filtered.
To inspect interfaces:
```bash
ip -br link
```
To check cgroup v2:
```bash
stat -fc %T /sys/fs/cgroup
```
Expected output: `cgroup2fs`.

## Verification status
These are source implementations and reproducible test instructions. Do not claim that they were executed unless you actually run them on a Linux/eBPF-capable system and capture the output.
