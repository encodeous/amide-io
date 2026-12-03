package udp

import (
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"testing"

	"github.com/encodeous/amide-io/mem"
	"golang.org/x/net/ipv6"
)

func newPool(t *testing.T) *mem.Pool {
	t.Helper()
	p, err := mem.NewPool(mem.PoolConfig{Headroom: 16, Tailroom: 32, Classes: []mem.Class{
		{Size: 2048, Count: 256},
		{Size: 1<<16 + 64, Count: 8},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return p
}

func TestReceiveAfterCloseIsErrClosed(t *testing.T) {
	sock := newSocket().(*socket)
	v4, v6, _, err := sock.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	sock.Close()
	c := newPool(t).NewCache(4)
	defer c.Release()
	bufs := make([]mem.Buf, sock.BatchSize())
	eps := make([]Endpoint, sock.BatchSize())
	for _, fn := range []ReceiveFunc{v4, v6} {
		// The ReceiveFuncs must not access conn-related fields on socket
		// unguarded. Close() nils the conn-related fields resulting in a panic
		// if they violate the mutex.
		if n, err := fn(c, bufs, eps); n != 0 || !errors.Is(err, net.ErrClosed) {
			t.Errorf("%s after Close: %d, %v, want net.ErrClosed", fn.PrettyName(), n, err)
		}
	}
}

func mockSetGSOSize(control *[]byte, gsoSize uint16) {
	*control = (*control)[:cap(*control)]
	binary.LittleEndian.PutUint16(*control, gsoSize)
}

func Test_coalesceMessages(t *testing.T) {
	cases := []struct {
		name     string
		buffs    [][]byte
		wantLens []int
		wantGSO  []int
	}{
		{
			name: "one message no coalesce",
			buffs: [][]byte{
				make([]byte, 1, 1),
			},
			wantLens: []int{1},
			wantGSO:  []int{0},
		},
		{
			name: "two messages equal len coalesce",
			buffs: [][]byte{
				make([]byte, 1, 2),
				make([]byte, 1, 1),
			},
			wantLens: []int{2},
			wantGSO:  []int{1},
		},
		{
			name: "two messages unequal len coalesce",
			buffs: [][]byte{
				make([]byte, 2, 3),
				make([]byte, 1, 1),
			},
			wantLens: []int{3},
			wantGSO:  []int{2},
		},
		{
			name: "three messages second unequal len coalesce",
			buffs: [][]byte{
				make([]byte, 2, 3),
				make([]byte, 1, 1),
				make([]byte, 2, 2),
			},
			wantLens: []int{3, 2},
			wantGSO:  []int{2, 0},
		},
		{
			name: "three messages gathered regardless of cap",
			buffs: [][]byte{
				make([]byte, 2, 2),
				make([]byte, 2, 2),
				make([]byte, 2, 2),
			},
			wantLens: []int{6},
			wantGSO:  []int{2},
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			ua := &net.UDPAddr{
				IP:   net.ParseIP("127.0.0.1").To4(),
				Port: 1,
			}
			msgs := make([]ipv6.Message, len(tt.buffs))
			for i := range msgs {
				msgs[i].Buffers = make([][]byte, 1, udpSegmentMaxDatagrams)
				msgs[i].OOB = make([]byte, 0, 2)
			}
			got := coalesceMessages(ua, &addr{AddrPort: ua.AddrPort()}, tt.buffs, msgs, mockSetGSOSize)
			if got != len(tt.wantLens) {
				t.Fatalf("got len %d want: %d", got, len(tt.wantLens))
			}
			for i := 0; i < got; i++ {
				if msgs[i].Addr != ua {
					t.Errorf("msgs[%d].Addr != passed addr", i)
				}
				gotLen := 0
				for _, b := range msgs[i].Buffers {
					gotLen += len(b)
				}
				if gotLen != tt.wantLens[i] {
					t.Errorf("length of msgs[%d] %d != %d", i, gotLen, tt.wantLens[i])
				}
				gotGSO, err := mockGetGSOSize(msgs[i].OOB)
				if err != nil {
					t.Fatalf("msgs[%d] getGSOSize err: %v", i, err)
				}
				if gotGSO != tt.wantGSO[i] {
					t.Errorf("msgs[%d] gsoSize %d != %d", i, gotGSO, tt.wantGSO[i])
				}
			}
		})
	}
}

func mockGetGSOSize(control []byte) (int, error) {
	if len(control) < 2 {
		return 0, nil
	}
	return int(binary.LittleEndian.Uint16(control)), nil
}

func Test_splitCoalesced(t *testing.T) {
	p := newPool(t)
	cases := []struct {
		name     string
		size     int
		gsoSize  int
		capacity int
		wantLens []int
		wantErr  bool
	}{
		{name: "not coalesced", size: 5, gsoSize: 0, capacity: 4, wantLens: []int{5}},
		{name: "even split", size: 6, gsoSize: 2, capacity: 4, wantLens: []int{2, 2, 2}},
		{name: "short tail", size: 5, gsoSize: 2, capacity: 4, wantLens: []int{2, 2, 1}},
		{name: "overflow", size: 6, gsoSize: 1, capacity: 4, wantLens: []int{1, 1, 1, 1}, wantErr: true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			rb, _ := p.GetLarge()
			copy(rb.Bytes()[rb.Headroom():], "abcdef")
			bufs := make([]mem.Buf, tt.capacity)
			eps := make([]Endpoint, tt.capacity)
			n, err := splitCoalesced(rb, tt.size, tt.gsoSize, nil, bufs, eps, 0)
			rb.Release()
			if (err != nil) != tt.wantErr {
				t.Fatalf("err: %v", err)
			}
			if n != len(tt.wantLens) {
				t.Fatalf("split into %d, want %d", n, len(tt.wantLens))
			}
			at := 0
			for i := range n {
				want := "abcdef"[at : at+tt.wantLens[i]]
				if string(bufs[i].Packet()) != want {
					t.Errorf("part %d: %q, want %q", i, bufs[i].Packet(), want)
				}
				at += tt.wantLens[i]
				bufs[i].Release()
			}
		})
	}
}

// A batch sent to the sock's own port comes back intact, whether or not the
// kernel coalesces it, and every buffer returns to the pool.
func TestStdNetBindLoopback(t *testing.T) {
	p := newPool(t)
	c := p.NewCache(16)
	defer c.Release()
	sock := newSocket()
	v4, _, port, err := sock.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	ep, err := sock.ParseEndpoint(net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}

	const count, size = 32, 1200
	out := make([]mem.Buf, count)
	for i := range out {
		out[i], _ = c.Get(size)
		pkt := out[i].Bytes()[out[i].Headroom():][:size]
		for j := range pkt {
			pkt[j] = byte(i)
		}
		out[i].SetLen(size)
	}
	if err := sock.Send(out, ep); err != nil {
		t.Fatal(err)
	}
	for i := range out {
		c.Put(out[i])
	}

	bufs := make([]mem.Buf, sock.BatchSize())
	eps := make([]Endpoint, sock.BatchSize())
	got, reads := 0, 0
	defer func() {
		sb := sock.(*socket)
		t.Logf("%d datagrams in %d reads, tx offload %v, rx offload %v", got, reads, sb.ipv4TxOffload, sb.ipv4RxOffload)
	}()
	for got < count {
		n, err := v4(c, bufs, eps)
		if err != nil {
			t.Fatal(err)
		}
		reads++
		for i := range n {
			pkt := bufs[i].Packet()
			if len(pkt) != size || pkt[0] != byte(got) || pkt[size-1] != byte(got) {
				t.Fatalf("datagram %d: len %d first %d", got, len(pkt), pkt[0])
			}
			c.Put(bufs[i])
			got++
		}
	}
}
