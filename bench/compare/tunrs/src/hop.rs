// hop forwards packets between two TUN devices with tun-rs, as bench/hop does
// with amide-io: one thread per direction, each reading a batch with
// recv_multiple and writing it with send_multiple. It takes bench/hop's flags.

mod args;

use bytes::BytesMut;
use std::sync::Arc;
use std::thread;
use tun_rs::{DeviceBuilder, GROTable, IDEAL_BATCH_SIZE, SyncDevice, VIRTIO_NET_HDR_LEN};

fn main() {
    let args = args::Args::parse();
    let mtu: u16 = args.get("mtu", "1500").parse().expect("-mtu");
    let a = Arc::new(open(&args.get("a", "hop0"), mtu));
    let b = Arc::new(open(&args.get("b", "hop1"), mtu));
    let t = {
        let (a, b) = (a.clone(), b.clone());
        thread::spawn(move || copy(&a, &b, mtu))
    };
    copy(&b, &a, mtu);
    t.join().unwrap();
}

fn open(name: &str, mtu: u16) -> SyncDevice {
    DeviceBuilder::new()
        .name(name)
        .mtu(mtu)
        .offload(true)
        .build_sync()
        .unwrap_or_else(|e| panic!("tun {name}: {e}"))
}

fn copy(src: &SyncDevice, dst: &SyncDevice, mtu: u16) {
    let mut original = vec![0u8; VIRTIO_NET_HDR_LEN + 65535];
    let mut bufs: Vec<BytesMut> = (0..IDEAL_BATCH_SIZE)
        .map(|_| BytesMut::zeroed(VIRTIO_NET_HDR_LEN + 65535))
        .collect();
    let mut sizes = vec![0; IDEAL_BATCH_SIZE];
    let mut gro = GROTable::default();
    loop {
        // room for a packet, as tun-rs's benchmark does: buffers keep their
        // capacity, so this zeroes at most a packet's worth
        for b in &mut bufs {
            b.resize(VIRTIO_NET_HDR_LEN + mtu as usize, 0);
        }
        let n = match src.recv_multiple(&mut original, &mut bufs, &mut sizes, VIRTIO_NET_HDR_LEN) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("read: {e}");
                continue;
            }
        };
        for i in 0..n {
            bufs[i].truncate(VIRTIO_NET_HDR_LEN + sizes[i]);
        }
        if let Err(e) = dst.send_multiple(&mut gro, &mut bufs[..n], VIRTIO_NET_HDR_LEN) {
            eprintln!("write: {e}");
        }
    }
}
