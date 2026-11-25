#![cfg(target_os = "linux")]

use handlemux::handoff::{receive_descriptor, send_descriptor, HandoffEnvelope};
use handlemux::identity::ConnectionId;
use handlemux::worker::Frame;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::thread;

#[test]
fn transfers_real_tcp_stream_and_preserves_bytes() {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let client = thread::spawn(move || {
        let mut stream = TcpStream::connect(address).unwrap();
        let frame = Frame {
            sequence: 1,
            payload: b"real-scm-rights-byte-proof".to_vec(),
        };
        let encoded = frame.encode().unwrap();
        stream.write_all(&encoded).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).unwrap();
        assert_eq!(echoed, encoded);
    });
    let (accepted, _) = listener.accept().unwrap();
    let (left, right) = UnixStream::pair().unwrap();
    let id = ConnectionId::new(1, 1, 1, 44).unwrap();
    let envelope = HandoffEnvelope::new(id, 1, "test-worker", 0, 7).unwrap();
    send_descriptor(left.as_raw_fd(), accepted.as_raw_fd(), &envelope).unwrap();
    drop(accepted);
    let (fd, received) = receive_descriptor(right.as_raw_fd()).unwrap();
    assert_eq!(received, envelope);
    let mut stream = unsafe { TcpStream::from_raw_fd(fd) };
    let frame = Frame::read_from(&mut stream).unwrap().unwrap();
    stream.write_all(&frame.encode().unwrap()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    client.join().unwrap();
}
