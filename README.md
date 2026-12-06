# amide-io

amide-io - optimized IO library for userspace networking in Go

## Description

amide-io provides the building blocks for high-performance userspace network
appliances, such as VPNs.

## Packages

```
udp      fast UDP sockets with segmentation and receive offloads (GSO/GRO)
tun      cross-platform TUN devices
mem      application-managed memory and allocator
route    system routes and interface addresses (Linux, macOS, Windows)
```

On Linux, macOS, and Windows, `tun.Device.Interface()` returns the handle for
reading and configuring the addresses and routes of a live TUN. Use the handle
before closing the TUN. `route.Routes()` reads routes across interfaces and can
be called before creating a TUN.

## Examples

Packets live in buffers from a `mem.Pool`. Each goroutine takes buffers
through its own cache, and releases every buffer it is handed.

```go
pool, _ := mem.NewPool(mem.PoolConfig{
	Headroom: 32, // room to add headers in front of a packet
	Tailroom: 32,
	Classes: []mem.Class{
		{Size: 2048, Count: 4096},   // packets
		{Size: 65 << 10, Count: 64}, // large reads (UDP GRO)
	},
})
c := pool.NewCache(64)
defer c.Release()

b, _ := c.Copy([]byte("hello"))
fmt.Println(string(b.Packet()))
c.Put(b)
```

Rather than choose the counts, size a pool with a `mem.Plan` for what its
users hold at most. A planned pool never runs out while they stay within it.

```go
plan := mem.NewPlan(mem.PoolConfig{
	Headroom: 32,
	Tailroom: 32,
	Classes:  []mem.Class{{Size: 2048}, {Size: 65 << 10}},
})
plan.Caches(3, 64)      // three goroutines, each with a cache of 64
plan.Buffers(128, 1500) // a TUN reader's batch, held until it is sent
packets, large := udp.ReceiveHolds(128)
plan.Buffers(2*packets, 1500) // two UDP receivers' batches,
plan.Large(2 * large)         // and the large blocks they read into
pool, _ := plan.NewPool()
```

A goroutine that only frees buffers others allocated releases them with
`pool.PutBatch`, rather than through a cache of its own.

Read packets from a TUN device:

```go
dev, _ := tun.CreateTUN("tun0", 1420)
bufs := make([]mem.Buf, dev.BatchSize())

n, _ := dev.Read(c, bufs)
for _, b := range bufs[:n] {
	fmt.Println(len(b.Packet()))
	c.Put(b)
}
```

Send and receive UDP:

```go
sock := udp.NewSocket()
v4, _, _, _ := sock.Open(51820) // IPv4; the second result receives IPv6
peer, _ := sock.ParseEndpoint("192.0.2.1:51820")

out, _ := c.Copy([]byte("hello"))
sock.Send([]mem.Buf{out}, peer) // the buffer stays yours
c.Put(out)

bufs = make([]mem.Buf, sock.BatchSize())
eps := make([]udp.Endpoint, sock.BatchSize())
n, _ = v4(c, bufs, eps) // on its own goroutine, one per family
dev.Write(bufs[:n]) // forward them to the TUN device
for _, b := range bufs[:n] {
	c.Put(b)
}
```

`bench/forward` is a complete TUN-to-UDP forwarder. See
[TUNING.md](TUNING.md) for how to run amide-io fast.

## Performance

Measured on an AWS m8azn.12xlarge (AMD EPYC 9R05), Linux 7.0, Go 1.27, each
program pinned to one core, with GOMAXPROCS=1, unless noted. Medians of three
runs (five for TUN -> UDP -> TUN) of the programs in `bench`, compared with
wireguard-go's `tun` and `conn` packages, tun-rs, and Go's standard library,
which reads and writes one packet at a time.
Only wireguard-go's packet I/O is used: no benchmark runs the WireGuard
protocol or encrypts anything. Every UDP socket has 7 MiB buffers, as amide-io
and wireguard-go ask for.

One TCP stream through two forwarders, TUN -> UDP -> veth -> UDP -> TUN:

```
amide-io                                36.5 Gbit/s
wireguard-go                            25.5 Gbit/s
tun-rs, with Rust's std UdpSocket        8.7 Gbit/s   (12.1 with 2 cores each)
Go's standard library                    5.5 Gbit/s
```

One TCP stream through one process forwarding between two TUN devices, on
one core, and on two, one per direction:

```
                                        1 core         2 cores
amide-io                                41.8 Gbit/s    45.6 Gbit/s
tun-rs                                  38.0 Gbit/s    44.9 Gbit/s
wireguard-go                            30.2 Gbit/s    32.2 Gbit/s
Go's standard library                    6.8 Gbit/s     8.0 Gbit/s
```

On two cores, amide-io uses blocking reads, with each forwarding goroutine
pinned to its core, and GOMAXPROCS=3; see [TUNING.md](TUNING.md).

UDP forwarding, 1400-byte datagrams:

```
amide-io                                69.0 Gbit/s   6.16 Mpps
wireguard-go                            51.9 Gbit/s   4.63 Mpps
Go's standard library                    6.0 Gbit/s   0.53 Mpps
```

For reference, one TCP stream through the kernel alone reaches 115.6 Gbit/s
over loopback, and 125.6 Gbit/s over veth.

Allocating and freeing a buffer, per buffer:

```
                                           mem      sync.Pool
one goroutine                              11.2 ns    8.2 ns
allocate on one goroutine, free elsewhere  11.7 ns   17.8 ns
```

`bench/compare` runs the other implementations in `bench`'s scripts.

## Credits

`tun` and `udp` are based on [wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT).
