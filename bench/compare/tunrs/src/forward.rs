// forward forwards packets between a TUN device and one UDP peer, as
// bench/forward does with amide-io: tun-rs with offloads for the TUN device,
// and Rust's standard UdpSocket, which sends and receives one datagram at a
// time, for UDP. Each datagram carries a 16-byte header. It takes
// bench/forward's flags.

mod args;

use bytes::BytesMut;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::thread;
use tun_rs::{DeviceBuilder, GROTable, IDEAL_BATCH_SIZE, SyncDevice, VIRTIO_NET_HDR_LEN};

const HEADER: usize = 16;
// packets start here in buffers: after room for the virtio header and ours
const OFFSET: usize = VIRTIO_NET_HDR_LEN + HEADER;

fn main() {
    let args = args::Args::parse();
    let name = args.get("tun", "amide0");
    let mtu: u16 = args.get("mtu", "1420").parse().expect("-mtu");
    let port: u16 = args.get("port", "51900").parse().expect("-port");
    let peer = args.get("peer", "");
    let dev = Arc::new(
        DeviceBuilder::new()
            .name(&name)
            .mtu(mtu)
            .offload(true)
            .build_sync()
            .unwrap_or_else(|e| panic!("tun {name}: {e}")),
    );
    let sock = Arc::new(UdpSocket::bind(("0.0.0.0", port)).expect("bind"));
    sock.connect(&peer).expect("peer");
    set_buffers(&sock);
    let t = {
        let (dev, sock) = (dev.clone(), sock.clone());
        thread::spawn(move || tun_to_udp(&dev, &sock, mtu))
    };
    udp_to_tun(&sock, &dev, mtu);
    t.join().unwrap();
}

// set_buffers gives the socket the 7 MiB buffers amide-io and wireguard-go ask
// for: forced past the system's limit when privileged, asked for otherwise.
fn set_buffers(sock: &UdpSocket) {
    let size: libc::c_int = 7 << 20;
    let set = |opt| unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            (&size as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    };
    for (force, plain) in [
        (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF),
        (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF),
    ] {
        if !set(force) {
            set(plain);
        }
    }
}

fn tun_to_udp(dev: &SyncDevice, sock: &UdpSocket, mtu: u16) {
    let mut original = vec![0u8; VIRTIO_NET_HDR_LEN + 65535];
    let mut bufs: Vec<BytesMut> = (0..IDEAL_BATCH_SIZE)
        .map(|_| BytesMut::zeroed(OFFSET + 65535))
        .collect();
    let mut sizes = vec![0; IDEAL_BATCH_SIZE];
    loop {
        // room for a packet: buffers keep their capacity, so this zeroes at
        // most a packet's worth
        for b in &mut bufs {
            b.resize(OFFSET + mtu as usize, 0);
        }
        let n = match dev.recv_multiple(&mut original, &mut bufs, &mut sizes, OFFSET) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("tun read: {e}");
                continue;
            }
        };
        for i in 0..n {
            let d = &mut bufs[i][OFFSET - HEADER..OFFSET + sizes[i]];
            d[..HEADER].fill(0);
            let _ = sock.send(d);
        }
    }
}

fn udp_to_tun(sock: &UdpSocket, dev: &SyncDevice, mtu: u16) {
    let fd = sock.as_raw_fd();
    let mut bufs: Vec<BytesMut> = (0..IDEAL_BATCH_SIZE)
        .map(|_| BytesMut::zeroed(OFFSET + 65535))
        .collect();
    let mut gro = GROTable::default();
    loop {
        // wait for a datagram, then take those already waiting, up to a batch
        let mut n = 0;
        while n < IDEAL_BATCH_SIZE {
            bufs[n].resize(OFFSET + mtu as usize, 0);
            let flags = if n == 0 { 0 } else { libc::MSG_DONTWAIT };
            let into = &mut bufs[n][OFFSET - HEADER..];
            let r = unsafe { libc::recv(fd, into.as_mut_ptr().cast(), into.len(), flags) };
            if r < 0 {
                if n == 0 {
                    continue;
                }
                break;
            }
            let r = r as usize;
            if r <= HEADER {
                continue;
            }
            bufs[n].truncate(OFFSET - HEADER + r);
            n += 1;
        }
        if let Err(e) = dev.send_multiple(&mut gro, &mut bufs[..n], OFFSET) {
            eprintln!("tun write: {e}");
        }
    }
}
