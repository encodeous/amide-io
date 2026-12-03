//go:build !linux && !android

package udp

import "golang.org/x/net/ipv6"

type mmsgState struct{}

// read reads one datagram into the first buffer and the control buffer of
// msgs[0], and stores its sender in r.addrs[0].
func (r *receiver) read(msgs []ipv6.Message) (int, error) {
	msg := &msgs[0]
	n, nn, flags, addr, err := r.conn.ReadMsgUDPAddrPort(msg.Buffers[0], msg.OOB)
	if err != nil {
		return 0, err
	}
	msg.N, msg.NN, msg.Flags = n, nn, flags
	r.addrs[0] = addr
	return 1, nil
}
