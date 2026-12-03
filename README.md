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
route    system routes and interface addresses (planned)
```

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

`examples/forward` is a complete TUN-to-UDP forwarder.

## Performance

Measured on an AMD Ryzen 9 7900X, Linux 7.0, Go 1.26, each process pinned to
one core with GOMAXPROCS=1.

End to end, one TCP stream through two `examples/forward` instances
(TUN -> UDP -> veth -> UDP -> TUN):

```
amide-io                                15.3 Gbit/s
copying received packets                14.4 Gbit/s
```

UDP send and receive over loopback, per datagram.

```
1 x 1400 bytes     5.7 us
8 x 1400 bytes     835 ns
64 x 1400 bytes    270 ns
64 x 200 bytes     151 ns
```

Allocating and freeing a buffer, per buffer:

```
                                           mem      sync.Pool
one goroutine                              6.2 ns     8.2 ns
allocate on one goroutine, free elsewhere  7.9 ns    14.6 ns
```

## Credits

`tun` and `udp` are based on [wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT).
