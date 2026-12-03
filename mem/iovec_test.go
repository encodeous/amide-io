package mem

import (
	"bytes"
	"testing"
)

// A header in its own buffer is gathered in front of a payload that shares a
// block with its neighbors, without writing into the neighbors.
func TestIovecsGatherHeaderAndSplitPayload(t *testing.T) {
	p := newPool(t)
	big, _ := p.GetLarge()
	copy(big.Bytes(), "AAAApayloadBBBB")
	payload := big.Split(4, 7)
	big.Release()
	hdr, _ := p.Copy([]byte("hdr:"))

	var v Iovecs
	v.Append(hdr)
	v.Append(payload)
	v.AppendBytes(nil)
	if v.Count() != 3 || v.Len() != 11 {
		t.Fatalf("count %d len %d", v.Count(), v.Len())
	}
	out := make([]byte, 64)
	if n := v.CopyTo(out); string(out[:n]) != "hdr:payload" {
		t.Fatalf("gathered %q", out[:n])
	}
	short := make([]byte, 6)
	if n := v.CopyTo(short); string(short[:n]) != "hdr:pa" {
		t.Fatalf("gathered into a short buffer: %q", short[:n])
	}

	v.Reset()
	if v.Count() != 0 || v.Len() != 0 || len(v.Slices()) != 0 {
		t.Fatal("reset left segments behind")
	}
	v.AppendBytes(bytes.Repeat([]byte{1}, 3))
	if v.Len() != 3 {
		t.Fatal("iovecs unusable after reset")
	}
	hdr.Release()
	payload.Release()
}
