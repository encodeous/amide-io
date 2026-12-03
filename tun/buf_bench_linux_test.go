package tun

import (
	"bytes"
	"os"
	"testing"

	"github.com/encodeous/amide-io/conn"
	"github.com/encodeous/amide-io/mem"
)

// BenchmarkWriteGRO writes batches of TCP segments of one flow to /dev/null:
// the cost of coalescing them and writing the result.
func BenchmarkWriteGRO(b *testing.B) {
	for _, batch := range []int{1, 8, 64} {
		b.Run("batch"+itoa(batch), func(b *testing.B) {
			p, err := mem.NewPool(mem.PoolConfig{Headroom: 16, Tailroom: 32, Classes: []mem.Class{
				{Size: 2048, Count: 256},
				{Size: 1<<16 + 64, Count: 4},
			}})
			if err != nil {
				b.Fatal(err)
			}
			c := p.NewCache(64)
			null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
			if err != nil {
				b.Fatal(err)
			}
			defer null.Close()
			tun := &NativeTun{
				tunFile:     null,
				vnetHdr:     true,
				tcpGROTable: newTCPGROTable(),
				udpGROTable: newUDPGROTable(),
				toWrite:     make([]int, 0, conn.IdealBatchSize),
				writeSlices: make([][]byte, 0, conn.IdealBatchSize),
			}
			const mss = 1360
			payload := bytes.Repeat([]byte{1}, mss)
			pkts := make([][]byte, batch)
			for i := range pkts {
				pkts[i] = tcp4(uint32(i*mss), payload)
			}
			bufs := make([]mem.Buf, batch)
			b.SetBytes(int64(batch * len(pkts[0])))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				// coalescing rewrites the packets, so restore them each time,
				// as fresh packets from the network would be
				b.StopTimer()
				for i := range bufs {
					if i == 0 {
						bufs[i], _ = c.GetLarge()
					} else {
						bufs[i], _ = c.Get(len(pkts[i]))
					}
					bufs[i].SetLen(copy(bufs[i].Bytes()[bufs[i].Headroom():], pkts[i]))
				}
				b.StartTimer()
				if _, err := tun.Write(bufs); err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
				for i := range bufs {
					c.Put(bufs[i])
				}
				b.StartTimer()
			}
			b.StopTimer()
			c.Release()
			if err := p.Close(); err != nil {
				b.Fatal(err)
			}
		})
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var s []byte
	for ; i > 0; i /= 10 {
		s = append([]byte{byte('0' + i%10)}, s...)
	}
	return string(s)
}
