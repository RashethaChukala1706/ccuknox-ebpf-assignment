# Problem 1 — XDP TCP port drop

`drop_port.py` embeds a small XDP program and loads it through BCC.

- It checks Ethernet, IPv4, and TCP headers with bounds checks.
- It reads the TCP destination port.
- A one-entry `BPF_ARRAY` map stores the blocked port.
- Userspace initializes the map; changing the map value while attached changes the rule without recompiling/reloading the BPF program.
- Matching packets return `XDP_DROP`; other packets return `XDP_PASS`.

Example:
```bash
sudo python3 drop_port.py --interface eth0 --port 4040
```

This demo is ingress-only, IPv4-only, and assumes untagged Ethernet frames.
