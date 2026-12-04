# Tuning

How to run amide-io fast.

## One goroutine per queue

Read each TUN queue and each UDP receive function from one goroutine of its
own, with its own `mem.PoolCache`. For more throughput than one core gives,
open a multi-queue TUN device with `tun.CreateMultiQueueTUN` and give each
queue its own UDP socket and goroutines. The kernel keeps a flow on one queue,
so its packets stay in order.

## Size the pool with a plan

A `mem.Plan` sizes a pool from what its users hold at most: add each
goroutine's `PoolCache`, and the buffers held at once, such as a batch per
reader until it is written; `udp.ReceiveHolds` gives what a receive function
holds, its packets and the large blocks it reads into, which `Plan.Large`
adds. A planned pool does not run out while its users stay within the plan.

Only goroutines that allocate need a `PoolCache`. A goroutine that only frees
buffers others allocated should free them with `Pool.PutBatch`, which keeps
nothing, so that free blocks do not collect where nothing allocates.

## Pin forwarding goroutines

The Go runtime moves a goroutine between threads, and threads between cores,
each time it blocks. A goroutine forwarding packets blocks thousands of times
a second, and lands on cold caches each time. Lock it to its thread and pin
the thread to a core of its own:

```go
runtime.LockOSThread()
var set unix.CPUSet
set.Set(cpu)
unix.SchedSetaffinity(0, &set) // 0: the calling thread
```

Restricting the whole process to some cores, with taskset or cgroups, is not
enough: the runtime's own threads still move between them. Leave the process
at least one core more than it has forwarding goroutines, for the runtime.

Pinning matters most in virtual machines, where waking a thread is expensive.

A pinned goroutine that reads a TUN device can also wait for packets in the
kernel rather than in Go's poller, with
`(*tun.NativeTun).SetBlockingReads(true)`: the kernel then wakes its thread
directly. Only do this where the goroutine has a core of its own; sharing a
core with other goroutines, it is slower.

## GOMAXPROCS

Set GOMAXPROCS to at least the number of forwarding goroutines plus one, so
that a forwarding goroutine never waits for a processor.

## Socket buffers

A UDP socket drops what arrives while its receive buffer is full. amide-io
asks for 7 MiB buffers, which a process with CAP_NET_ADMIN gets whatever the
system's limit; otherwise the kernel caps them at `net.core.rmem_max` and
`net.core.wmem_max`. If `nstat -az UdpRcvbufErrors` grows, raise those to at
least 7340032.
