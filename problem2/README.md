# Problem 2 — process-specific TCP connect restriction

The cgroup socket-address `connect4` and `connect6` hooks run when a process attempts an IPv4 or IPv6 `connect()` operation. The program checks the current task's `comm` and destination port. For the configured process, the allowed port returns 1 and other ports return 0 (deny). Other process names are allowed.

The process must be inside the cgroup before making connection attempts. The kernel's task `comm` field is limited to 16 bytes including the terminating NUL (15 visible bytes).

This is a connection-attempt policy. It does not, by itself, police every packet after connection establishment, incoming connections, or traffic generated through sockets that were connected before the policy was attached.
