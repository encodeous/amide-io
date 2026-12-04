/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package tun

/* Implementation of the TUN device interface for linux
 */

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/rwcancel"
	"github.com/encodeous/amide-io/udp"
	"golang.org/x/sys/unix"
)

const (
	cloneDevicePath = "/dev/net/tun"
	ifReqSize       = unix.IFNAMSIZ + 64
)

type NativeTun struct {
	tunFile                 *os.File
	index                   int32      // if index
	errors                  chan error // async error handling
	events                  chan Event // device related events
	netlinkSock             int
	netlinkCancel           *rwcancel.RWCancel
	hackListenerClosed      sync.Mutex
	statusListenersShutdown chan struct{}
	batchSize               int
	vnetHdr                 bool
	udpGSO                  bool

	closeOnce sync.Once
	closed    atomic.Bool // set by Close, before the file is closed

	nameOnce  sync.Once // guards calling initNameCache, which sets following fields
	nameCache string    // name of interface
	nameErr   error

	readOpMu sync.Mutex                    // readOpMu guards readBuff and the reader fields
	readBuff [virtioNetHdrLen + 65535]byte // if vnetHdr every read() is prefixed by virtioNetHdr

	// With blocking, reads wait in poll(2) rather than Go's poller, which the
	// kernel wakes directly; Close signals cancelFd to wake them. See
	// SetBlockingReads.
	hasReader bool
	blocking  bool
	rawConn   syscall.RawConn
	rawRead   func(fd uintptr) bool // tun.readWait
	rawBuf    []byte                // readWait's buffer and results
	rawN      int
	rawErr    error
	cancelFd  int // an eventfd
	pollFds   [2]unix.PollFd

	writeOpMu   sync.Mutex // writeOpMu guards toWrite, tcpGROTable
	toWrite     []int
	writeSlices [][]byte    // packets of the buffers being written
	gro         groBatch    // coalescing state of the write
	wv          writevState // state of the writev in progress

	readSlices  [][]byte // segments of a GSO read
	readSizes   []int
	tcpGROTable *tcpGROTable
	udpGROTable *udpGROTable
}

func (tun *NativeTun) File() *os.File {
	return tun.tunFile
}

func (tun *NativeTun) routineHackListener() {
	defer tun.hackListenerClosed.Unlock()
	/* This is needed for the detection to work across network namespaces
	 * If you are reading this and know a better method, please get in touch.
	 */
	last := 0
	const (
		up   = 1
		down = 2
	)
	for {
		sysconn, err := tun.tunFile.SyscallConn()
		if err != nil {
			return
		}
		err2 := sysconn.Control(func(fd uintptr) {
			_, err = unix.Write(int(fd), nil)
		})
		if err2 != nil {
			return
		}
		switch err {
		case unix.EINVAL:
			if last != up {
				// If the tunnel is up, it reports that write() is
				// allowed but we provided invalid data.
				tun.events <- EventUp
				last = up
			}
		case unix.EIO:
			if last != down {
				// If the tunnel is down, it reports that no I/O
				// is possible, without checking our provided data.
				tun.events <- EventDown
				last = down
			}
		default:
			return
		}
		select {
		case <-time.After(time.Second):
			// nothing
		case <-tun.statusListenersShutdown:
			return
		}
	}
}

func createNetlinkSocket() (int, error) {
	sock, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	saddr := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR,
	}
	err = unix.Bind(sock, saddr)
	if err != nil {
		return -1, err
	}
	return sock, nil
}

func (tun *NativeTun) routineNetlinkListener() {
	defer func() {
		unix.Close(tun.netlinkSock)
		tun.hackListenerClosed.Lock()
		close(tun.events)
		tun.netlinkCancel.Close()
	}()

	for msg := make([]byte, 1<<16); ; {
		var err error
		var msgn int
		for {
			msgn, _, _, _, err = unix.Recvmsg(tun.netlinkSock, msg[:], nil, 0)
			if err == nil || !rwcancel.RetryAfterError(err) {
				break
			}
			if !tun.netlinkCancel.ReadyRead() {
				tun.errors <- fmt.Errorf("netlink socket closed: %w", err)
				return
			}
		}
		if err != nil {
			tun.errors <- fmt.Errorf("failed to receive netlink message: %w", err)
			return
		}

		select {
		case <-tun.statusListenersShutdown:
			return
		default:
		}

		wasEverUp := false
		for remain := msg[:msgn]; len(remain) >= unix.SizeofNlMsghdr; {

			hdr := *(*unix.NlMsghdr)(unsafe.Pointer(&remain[0]))

			if int(hdr.Len) > len(remain) {
				break
			}

			switch hdr.Type {
			case unix.NLMSG_DONE:
				remain = []byte{}

			case unix.RTM_NEWLINK:
				info := *(*unix.IfInfomsg)(unsafe.Pointer(&remain[unix.SizeofNlMsghdr]))
				remain = remain[hdr.Len:]

				if info.Index != tun.index {
					// not our interface
					continue
				}

				if info.Flags&unix.IFF_RUNNING != 0 {
					tun.events <- EventUp
					wasEverUp = true
				}

				if info.Flags&unix.IFF_RUNNING == 0 {
					// Don't emit EventDown before we've ever emitted EventUp.
					// This avoids a startup race with HackListener, which
					// might detect Up before we have finished reporting Down.
					if wasEverUp {
						tun.events <- EventDown
					}
				}

				tun.events <- EventMTUUpdate

			default:
				remain = remain[hdr.Len:]
			}
		}
	}
}

func getIFIndex(name string) (int32, error) {
	fd, err := unix.Socket(
		unix.AF_INET,
		unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,
		0,
	)
	if err != nil {
		return 0, err
	}

	defer unix.Close(fd)

	var ifr [ifReqSize]byte
	copy(ifr[:], name)
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.SIOCGIFINDEX),
		uintptr(unsafe.Pointer(&ifr[0])),
	)

	if errno != 0 {
		return 0, errno
	}

	return *(*int32)(unsafe.Pointer(&ifr[unix.IFNAMSIZ])), nil
}

func (tun *NativeTun) setMTU(n int) error {
	name, err := tun.Name()
	if err != nil {
		return err
	}

	// open datagram socket
	fd, err := unix.Socket(
		unix.AF_INET,
		unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,
		0,
	)
	if err != nil {
		return err
	}

	defer unix.Close(fd)

	// do ioctl call
	var ifr [ifReqSize]byte
	copy(ifr[:], name)
	*(*uint32)(unsafe.Pointer(&ifr[unix.IFNAMSIZ])) = uint32(n)
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.SIOCSIFMTU),
		uintptr(unsafe.Pointer(&ifr[0])),
	)

	if errno != 0 {
		return fmt.Errorf("failed to set MTU of TUN device: %w", errno)
	}

	return nil
}

func (tun *NativeTun) MTU() (int, error) {
	name, err := tun.Name()
	if err != nil {
		return 0, err
	}

	// open datagram socket
	fd, err := unix.Socket(
		unix.AF_INET,
		unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,
		0,
	)
	if err != nil {
		return 0, err
	}

	defer unix.Close(fd)

	// do ioctl call

	var ifr [ifReqSize]byte
	copy(ifr[:], name)
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.SIOCGIFMTU),
		uintptr(unsafe.Pointer(&ifr[0])),
	)
	if errno != 0 {
		return 0, fmt.Errorf("failed to get MTU of TUN device: %w", errno)
	}

	return int(*(*int32)(unsafe.Pointer(&ifr[unix.IFNAMSIZ]))), nil
}

func (tun *NativeTun) Name() (string, error) {
	tun.nameOnce.Do(tun.initNameCache)
	return tun.nameCache, tun.nameErr
}

func (tun *NativeTun) initNameCache() {
	tun.nameCache, tun.nameErr = tun.nameSlow()
}

func (tun *NativeTun) nameSlow() (string, error) {
	sysconn, err := tun.tunFile.SyscallConn()
	if err != nil {
		return "", err
	}
	var ifr [ifReqSize]byte
	var errno syscall.Errno
	err = sysconn.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall(
			unix.SYS_IOCTL,
			fd,
			uintptr(unix.TUNGETIFF),
			uintptr(unsafe.Pointer(&ifr[0])),
		)
	})
	if err != nil {
		return "", fmt.Errorf("failed to get name of TUN device: %w", err)
	}
	if errno != 0 {
		return "", fmt.Errorf("failed to get name of TUN device: %w", errno)
	}
	return unix.ByteSliceToString(ifr[:]), nil
}

// WriteHeadroom is the headroom Write needs in every buffer. Linux needs none:
// the virtio network header and coalesced payloads are gathered with writev.
const WriteHeadroom = 0

// Write writes bufs, coalescing segments of the same flow into one write when
// the device supports offloads. Coalescing rewrites the IP and transport
// headers of the first packet of each coalesced group in place.
func (tun *NativeTun) Write(bufs []mem.Buf) (int, error) {
	tun.writeOpMu.Lock()
	defer func() {
		tun.tcpGROTable.reset()
		tun.udpGROTable.reset()
		tun.writeOpMu.Unlock()
	}()
	tun.toWrite = tun.toWrite[:0]
	pkts := tun.writeSlices[:0]
	defer func() {
		clear(pkts)
		tun.writeSlices = pkts[:0]
	}()
	for i := range bufs {
		pkts = append(pkts, bufs[i].Packet())
	}
	if !tun.vnetHdr {
		for _, pkt := range pkts {
			if _, err := tun.tunFile.Write(pkt); err != nil {
				if errors.Is(err, syscall.EBADFD) {
					err = os.ErrClosed
				}
				return 0, err
			}
		}
		return len(bufs), nil
	}
	if err := handleGRO(pkts, 0, tun.tcpGROTable, tun.udpGROTable, tun.udpGSO, &tun.toWrite, &tun.gro); err != nil {
		return 0, err
	}
	var errs error
	for _, i := range tun.toWrite {
		v := &tun.wv.iov
		v.Reset()
		v.AppendBytes(tun.gro.hdrs[i][:])
		v.AppendBytes(pkts[i])
		for _, seg := range tun.gro.segs[i] {
			v.AppendBytes(seg)
		}
		err := tun.writev()
		if errors.Is(err, syscall.EBADFD) || (err != nil && tun.closed.Load()) {
			return 0, os.ErrClosed
		}
		errs = errors.Join(errs, err)
	}
	if errs != nil {
		return 0, errs
	}
	return len(bufs), nil
}

// writevState is the state of one writev to the device, kept to avoid
// allocating a closure for every write.
type writevState struct {
	iov  mem.Iovecs
	raw  syscall.RawConn
	fn   func(fd uintptr) bool
	err  syscall.Errno
	vecs []unix.Iovec
}

// writev writes tun.wv.iov to the device as one packet.
func (tun *NativeTun) writev() error {
	wv := &tun.wv
	if wv.raw == nil {
		raw, err := tun.tunFile.SyscallConn()
		if err != nil {
			return err
		}
		wv.raw = raw
		wv.fn = func(fd uintptr) bool {
			_, _, wv.err = unix.Syscall(unix.SYS_WRITEV, fd, uintptr(unsafe.Pointer(&wv.vecs[0])), uintptr(len(wv.vecs)))
			return wv.err != unix.EAGAIN
		}
	}
	wv.vecs = wv.iov.Unix()
	err := wv.raw.Write(wv.fn)
	wv.vecs = nil
	if err != nil {
		return err
	}
	if wv.err != 0 {
		return wv.err
	}
	return nil
}

// handleVirtioRead splits in into buffers from c, stored in bufs, and returns
// the number of packets read.
func (tun *NativeTun) handleVirtioRead(in []byte, c *mem.PoolCache, bufs []mem.Buf) (int, error) {
	var hdr virtioNetHdr
	err := hdr.decode(in)
	if err != nil {
		return 0, err
	}
	in = in[virtioNetHdrLen:]
	if hdr.gsoType == unix.VIRTIO_NET_HDR_GSO_NONE {
		if hdr.flags&unix.VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
			// This means CHECKSUM_PARTIAL in skb context. We are responsible
			// for computing the checksum starting at hdr.csumStart and placing
			// at hdr.csumOffset.
			err = gsoNoneChecksum(in, hdr.csumStart, hdr.csumOffset)
			if err != nil {
				return 0, err
			}
		}
		b, err := copyIn(c, in)
		if err != nil {
			return 0, err
		}
		bufs[0] = b
		return 1, nil
	}
	if hdr.gsoType != unix.VIRTIO_NET_HDR_GSO_TCPV4 && hdr.gsoType != unix.VIRTIO_NET_HDR_GSO_TCPV6 && hdr.gsoType != unix.VIRTIO_NET_HDR_GSO_UDP_L4 {
		return 0, fmt.Errorf("unsupported virtio GSO type: %d", hdr.gsoType)
	}

	ipVersion := in[0] >> 4
	switch ipVersion {
	case 4:
		if hdr.gsoType != unix.VIRTIO_NET_HDR_GSO_TCPV4 && hdr.gsoType != unix.VIRTIO_NET_HDR_GSO_UDP_L4 {
			return 0, fmt.Errorf("ip header version: %d, GSO type: %d", ipVersion, hdr.gsoType)
		}
	case 6:
		if hdr.gsoType != unix.VIRTIO_NET_HDR_GSO_TCPV6 && hdr.gsoType != unix.VIRTIO_NET_HDR_GSO_UDP_L4 {
			return 0, fmt.Errorf("ip header version: %d, GSO type: %d", ipVersion, hdr.gsoType)
		}
	default:
		return 0, fmt.Errorf("invalid ip header version: %d", ipVersion)
	}

	// Don't trust hdr.hdrLen from the kernel as it can be equal to the length
	// of the entire first packet when the kernel is handling it as part of a
	// FORWARD path. Instead, parse the transport header length and add it onto
	// csumStart, which is synonymous for IP header length.
	if hdr.gsoType == unix.VIRTIO_NET_HDR_GSO_UDP_L4 {
		hdr.hdrLen = hdr.csumStart + 8
	} else {
		if len(in) <= int(hdr.csumStart+12) {
			return 0, errors.New("packet is too short")
		}

		tcpHLen := uint16(in[hdr.csumStart+12] >> 4 * 4)
		if tcpHLen < 20 || tcpHLen > 60 {
			// A TCP header must be between 20 and 60 bytes in length.
			return 0, fmt.Errorf("tcp header len is invalid: %d", tcpHLen)
		}
		hdr.hdrLen = hdr.csumStart + tcpHLen
	}

	if len(in) < int(hdr.hdrLen) {
		return 0, fmt.Errorf("length of packet (%d) < virtioNetHdr.hdrLen (%d)", len(in), hdr.hdrLen)
	}

	if hdr.hdrLen < hdr.csumStart {
		return 0, fmt.Errorf("virtioNetHdr.hdrLen (%d) < virtioNetHdr.csumStart (%d)", hdr.hdrLen, hdr.csumStart)
	}
	cSumAt := int(hdr.csumStart + hdr.csumOffset)
	if cSumAt+1 >= len(in) {
		return 0, fmt.Errorf("end of checksum offset (%d) exceeds packet length (%d)", cSumAt+1, len(in))
	}

	if hdr.gsoSize == 0 {
		return 0, errors.New("virtioNetHdr.gsoSize is zero")
	}
	segs := (len(in) - int(hdr.hdrLen) + int(hdr.gsoSize) - 1) / int(hdr.gsoSize)
	if segs > len(bufs) {
		return 0, ErrTooManySegments
	}
	if segs > len(tun.readSlices) {
		tun.readSlices = make([][]byte, segs)
		tun.readSizes = make([]int, segs)
	}
	out := tun.readSlices[:segs]
	sizes := tun.readSizes[:segs]
	defer clear(out)
	for i := range segs {
		b, ok := c.Get(int(hdr.hdrLen) + int(hdr.gsoSize))
		if !ok {
			releaseAll(bufs[:i])
			return 0, mem.ErrNoBuffer
		}
		bufs[i] = b
		out[i] = b.Bytes()[b.Headroom():]
	}
	n, err := gsoSplit(in, hdr, out, sizes, 0, ipVersion == 6)
	if err != nil {
		releaseAll(bufs[:segs])
		return 0, err
	}
	for i := range n {
		bufs[i].SetLen(sizes[i])
	}
	releaseAll(bufs[n:segs])
	return n, nil
}

func (tun *NativeTun) Read(c *mem.PoolCache, bufs []mem.Buf) (int, error) {
	tun.readOpMu.Lock()
	defer tun.readOpMu.Unlock()
	if tun.closed.Load() {
		// before tun.errors, where closing the listeners reports errors
		return 0, os.ErrClosed
	}
	select {
	case err := <-tun.errors:
		return 0, err
	default:
		readInto := tun.readBuff[:]
		if !tun.vnetHdr {
			readInto = readInto[virtioNetHdrLen:]
		}
		n, err := tun.read(readInto)
		if errors.Is(err, syscall.EBADFD) {
			err = os.ErrClosed
		}
		if err != nil {
			return 0, err
		}
		if tun.vnetHdr {
			return tun.handleVirtioRead(readInto[:n], c, bufs)
		}
		b, err := copyIn(c, readInto[:n])
		if err != nil {
			return 0, err
		}
		bufs[0] = b
		return 1, nil
	}
}

// SetBlockingReads sets whether a read that finds no packet waits in poll(2),
// on its thread, rather than in Go's poller, parking its goroutine. In poll,
// the kernel wakes the reading thread itself, without another thread seeing
// the device ready and scheduling the goroutine again, which is faster; but
// the thread keeps its Go processor while it waits, from the goroutines that
// need it, until the runtime takes it back.
//
// Block only in a goroutine that has a core of its own: one pinned to a core,
// with GOMAXPROCS above the number of such goroutines. Sharing a core with
// other goroutines, blocking reads are markedly slower.
//
// SetBlockingReads waits for a read in progress to return. Set it before
// reading.
func (tun *NativeTun) SetBlockingReads(on bool) error {
	tun.readOpMu.Lock()
	defer tun.readOpMu.Unlock()
	if on && !tun.hasReader {
		return errors.New("tun: blocking reads are not supported on this device")
	}
	tun.blocking = on
	return nil
}

// initReader prepares reads that wait in poll(2); see SetBlockingReads.
func (tun *NativeTun) initReader() error {
	var err error
	tun.rawConn, err = tun.tunFile.SyscallConn()
	if err != nil {
		return err
	}
	tun.cancelFd, err = unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		return os.NewSyscallError("eventfd", err)
	}
	tun.pollFds[1] = unix.PollFd{Fd: int32(tun.cancelFd), Events: unix.POLLIN}
	tun.rawRead = tun.readWait // made once, so that reads do not allocate it
	tun.hasReader = true
	return nil
}

// read reads one packet into b. With blocking reads, see readWait. Called
// with readOpMu held.
func (tun *NativeTun) read(b []byte) (int, error) {
	if !tun.hasReader || !tun.blocking {
		return tun.tunFile.Read(b)
	}
	tun.rawBuf = b
	err := tun.rawConn.Read(tun.rawRead)
	n, rerr := tun.rawN, tun.rawErr
	tun.rawBuf, tun.rawErr = nil, nil
	if err != nil {
		if tun.closed.Load() {
			// Close closed the file first: the poller's "use of closed file"
			return 0, os.ErrClosed
		}
		return 0, err
	}
	return n, rerr
}

// readWait reads a packet from fd into tun.rawBuf, setting tun.rawN and
// tun.rawErr. The descriptor is non-blocking: when it has no packet, readWait
// waits in poll(2) until it does, or until Close signals cancelFd. It runs
// within RawConn.Read, so that Close cannot release the descriptor's number
// while it uses it.
func (tun *NativeTun) readWait(fd uintptr) bool {
	tun.pollFds[0] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
	for {
		if tun.closed.Load() {
			tun.rawN, tun.rawErr = 0, os.ErrClosed
			return true
		}
		n, err := unix.Read(int(fd), tun.rawBuf)
		switch err {
		case nil:
			tun.rawN, tun.rawErr = n, nil
			return true
		case unix.EINTR:
			continue
		case unix.EAGAIN:
		default:
			tun.rawN, tun.rawErr = 0, &os.PathError{Op: "read", Path: tun.tunFile.Name(), Err: err}
			return true
		}
		for {
			_, err = unix.Poll(tun.pollFds[:], -1)
			if err != unix.EINTR {
				break
			}
		}
		if err != nil {
			tun.rawN, tun.rawErr = 0, os.NewSyscallError("poll", err)
			return true
		}
		if tun.pollFds[1].Revents != 0 {
			tun.rawN, tun.rawErr = 0, os.ErrClosed
			return true
		}
	}
}

func (tun *NativeTun) Events() <-chan Event {
	return tun.events
}

func (tun *NativeTun) Close() error {
	var err1, err2 error
	tun.closeOnce.Do(func() {
		tun.closed.Store(true)
		if tun.hasReader {
			// wake a read waiting in poll; the eventfd stays readable, so
			// that later reads return at once
			one := [8]byte{1}
			unix.Write(tun.cancelFd, one[:])
		}
		if tun.statusListenersShutdown != nil {
			close(tun.statusListenersShutdown)
			if tun.netlinkCancel != nil {
				err1 = tun.netlinkCancel.Cancel()
			}
		} else if tun.events != nil {
			close(tun.events)
		}
		// wakes a read waiting in Go's poller; a blocking read keeps the
		// descriptor open until it returns
		err2 = tun.tunFile.Close()
		if tun.hasReader {
			// every read returns now: wait for them, as they poll cancelFd
			tun.readOpMu.Lock()
			unix.Close(tun.cancelFd)
			tun.hasReader = false
			tun.readOpMu.Unlock()
		}
	})
	if err1 != nil {
		return err1
	}
	return err2
}

func (tun *NativeTun) BatchSize() int {
	return tun.batchSize
}

const (
	// TODO: support TSO with ECN bits
	tunTCPOffloads = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
	tunUDPOffloads = unix.TUN_F_USO4 | unix.TUN_F_USO6
)

func (tun *NativeTun) initFromFlags(name string) error {
	sc, err := tun.tunFile.SyscallConn()
	if err != nil {
		return err
	}
	if e := sc.Control(func(fd uintptr) {
		var (
			ifr *unix.Ifreq
		)
		ifr, err = unix.NewIfreq(name)
		if err != nil {
			return
		}
		err = unix.IoctlIfreq(int(fd), unix.TUNGETIFF, ifr)
		if err != nil {
			return
		}
		got := ifr.Uint16()
		if got&unix.IFF_VNET_HDR != 0 {
			// tunTCPOffloads were added in Linux v2.6. We require their support
			// if IFF_VNET_HDR is set.
			err = unix.IoctlSetInt(int(fd), unix.TUNSETOFFLOAD, tunTCPOffloads)
			if err != nil {
				return
			}
			tun.vnetHdr = true
			tun.batchSize = udp.IdealBatchSize
			// tunUDPOffloads were added in Linux v6.2. We do not return an
			// error if they are unsupported at runtime.
			tun.udpGSO = unix.IoctlSetInt(int(fd), unix.TUNSETOFFLOAD, tunTCPOffloads|tunUDPOffloads) == nil
		} else {
			tun.batchSize = 1
		}
	}); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	return tun.initReader()
}

// openQueue opens a queue of the TUN device name, created if it does not
// exist, with flags in addition to the usual ones, and returns its file
// descriptor, nonblocking.
func openQueue(name string, flags uint16) (int, error) {
	nfd, err := unix.Open(cloneDevicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return -1, fmt.Errorf("CreateTUN(%q) failed; %s does not exist", name, cloneDevicePath)
		}
		return -1, err
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(nfd)
		return -1, err
	}
	// IFF_VNET_HDR enables the "tun status hack" via routineHackListener()
	// where a null write will return EINVAL indicating the TUN is up.
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR | flags)
	err = unix.IoctlIfreq(nfd, unix.TUNSETIFF, ifr)
	if err != nil {
		unix.Close(nfd)
		return -1, err
	}

	err = unix.SetNonblock(nfd, true)
	if err != nil {
		unix.Close(nfd)
		return -1, err
	}
	// Note that the above -- open,ioctl,nonblock -- must happen prior to
	// handing it to netpoll.
	return nfd, nil
}

// CreateTUN creates a Device with the provided name and MTU.
func CreateTUN(name string, mtu int) (Device, error) {
	nfd, err := openQueue(name, 0)
	if err != nil {
		return nil, err
	}
	return CreateTUNFromFile(os.NewFile(uintptr(nfd), cloneDevicePath), mtu)
}

// CreateMultiQueueTUN creates a TUN device with the given number of queues,
// and returns a Device for each. The kernel assigns each flow to one queue by
// hash, so that the queues can be read and written in parallel while each
// flow stays in order. The first Device reports the device's events and sets
// its MTU; the others report no events. Each Device is closed on its own.
func CreateMultiQueueTUN(name string, mtu, queues int) ([]Device, error) {
	if queues < 1 {
		return nil, errors.New("tun: a device needs at least one queue")
	}
	devs := make([]Device, 0, queues)
	fail := func(err error) ([]Device, error) {
		for _, d := range devs {
			d.Close()
		}
		return nil, err
	}
	for i := range queues {
		nfd, err := openQueue(name, unix.IFF_MULTI_QUEUE)
		if err != nil {
			return fail(err)
		}
		file := os.NewFile(uintptr(nfd), cloneDevicePath)
		if i == 0 {
			d, err := CreateTUNFromFile(file, mtu)
			if err != nil {
				file.Close()
				return fail(err)
			}
			devs = append(devs, d)
			// name may be a pattern, such as "tun%d"
			if name, err = d.Name(); err != nil {
				return fail(err)
			}
			continue
		}
		d, err := newQueue(file, name)
		if err != nil {
			file.Close()
			return fail(err)
		}
		devs = append(devs, d)
	}
	return devs, nil
}

// newQueue returns a Device for another queue of the TUN device name, which
// reports no events.
func newQueue(file *os.File, name string) (Device, error) {
	tun := &NativeTun{
		tunFile:     file,
		events:      make(chan Event),
		errors:      make(chan error, 5),
		tcpGROTable: newTCPGROTable(),
		udpGROTable: newUDPGROTable(),
		toWrite:     make([]int, 0, udp.IdealBatchSize),
		writeSlices: make([][]byte, 0, udp.IdealBatchSize),
		readSlices:  make([][]byte, udp.IdealBatchSize),
		readSizes:   make([]int, udp.IdealBatchSize),
	}
	if err := tun.initFromFlags(name); err != nil {
		return nil, err
	}
	return tun, nil
}

// CreateTUNFromFile creates a Device from an os.File with the provided MTU.
// If it fails, it closes file.
func CreateTUNFromFile(file *os.File, mtu int) (Device, error) {
	tun := &NativeTun{
		tunFile:                 file,
		events:                  make(chan Event, 5),
		errors:                  make(chan error, 5),
		statusListenersShutdown: make(chan struct{}),
		tcpGROTable:             newTCPGROTable(),
		udpGROTable:             newUDPGROTable(),
		toWrite:                 make([]int, 0, udp.IdealBatchSize),
		writeSlices:             make([][]byte, 0, udp.IdealBatchSize),
		readSlices:              make([][]byte, udp.IdealBatchSize),
		readSizes:               make([]int, udp.IdealBatchSize),
	}

	// Close undoes whatever is done, including starting the listeners
	fail := func(err error) (Device, error) {
		tun.Close()
		return nil, err
	}

	name, err := tun.Name()
	if err != nil {
		return fail(err)
	}

	err = tun.initFromFlags(name)
	if err != nil {
		return fail(err)
	}

	// start event listener
	tun.index, err = getIFIndex(name)
	if err != nil {
		return fail(err)
	}

	tun.netlinkSock, err = createNetlinkSocket()
	if err != nil {
		return fail(err)
	}
	tun.netlinkCancel, err = rwcancel.NewRWCancel(tun.netlinkSock)
	if err != nil {
		unix.Close(tun.netlinkSock)
		return fail(err)
	}

	tun.hackListenerClosed.Lock()
	go tun.routineNetlinkListener()
	go tun.routineHackListener() // cross namespace

	err = tun.setMTU(mtu)
	if err != nil {
		return fail(err)
	}

	return tun, nil
}

// CreateUnmonitoredTUNFromFD creates a Device from the provided file
// descriptor.
func CreateUnmonitoredTUNFromFD(fd int) (Device, string, error) {
	err := unix.SetNonblock(fd, true)
	if err != nil {
		return nil, "", err
	}
	file := os.NewFile(uintptr(fd), "/dev/tun")
	tun := &NativeTun{
		tunFile:     file,
		events:      make(chan Event, 5),
		errors:      make(chan error, 5),
		tcpGROTable: newTCPGROTable(),
		udpGROTable: newUDPGROTable(),
		toWrite:     make([]int, 0, udp.IdealBatchSize),
		writeSlices: make([][]byte, 0, udp.IdealBatchSize),
		readSlices:  make([][]byte, udp.IdealBatchSize),
		readSizes:   make([]int, udp.IdealBatchSize),
	}
	name, err := tun.Name()
	if err != nil {
		return nil, "", err
	}
	err = tun.initFromFlags(name)
	if err != nil {
		return nil, "", err
	}
	return tun, name, err
}
