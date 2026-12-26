//! A QUIC echo between two endpoints on a pair of DPDK ring ports, so the socket
//! runs through real DPDK queues without a NIC, hugepages, or root.
#![cfg(all(quinn_dpdk, feature = "rustls-ring"))]

use std::{
    io::IoSliceMut,
    net::Ipv4Addr,
    sync::{Arc, mpsc},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use quinn::{
    AsyncUdpSocket, ClientConfig, Endpoint, EndpointConfig, ServerConfig, TokioRuntime, dpdk,
    udp::{RecvMeta, Transmit},
};
use rustls::pki_types::PrivatePkcs8KeyDer;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_over_ring_pair() {
    dpdk::init(&[
        "quinn-test",
        "--no-huge",
        "-m",
        "256",
        "--no-pci",
        // Stands in for a NIC's crypto engine
        "--vdev=crypto_openssl",
        "--in-memory",
        "--no-telemetry",
        "-l",
        "0",
        "--log-level",
        "*:warning",
    ])
    .unwrap();
    let (a, b) = dpdk::Device::ring_pair().unwrap();
    let server_ip = Ipv4Addr::new(10, 0, 0, 1);
    // The server learns the client's MAC from its first packet; only the client
    // needs a gateway, and broadcast reaches the other end of the pair. Each ring
    // port has 4 transmit queues, so the two workers send on separate ones.
    let server_device = dpdk::Device::start(a, server_ip, None, 4).unwrap();
    let client_device =
        dpdk::Device::start(b, Ipv4Addr::new(10, 0, 0, 2), Some([0xff; 6]), 4).unwrap();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let server_config =
        ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key.into()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client_config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();

    // A thread receives while the runtime is busy; a task receives everything in one turn.
    for (port, turn) in [(4434, None), (4435, Some(Duration::from_secs(10)))] {
        answers_a_burst(
            server_config.clone(),
            &server_device,
            &client_device,
            port,
            turn,
        );
    }

    let server = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(server_config),
        server_device.bind(4433, None).unwrap(),
        Arc::new(TokioRuntime),
    )
    .unwrap();
    let mut client = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        client_device.bind(5000, None).unwrap(),
        Arc::new(TokioRuntime),
    )
    .unwrap();
    client.set_default_client_config(client_config);

    sends_through_the_engine(&server, &client, &server_device).await;

    let echo = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let data = recv.read_to_end(usize::MAX).await.unwrap();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        conn.closed().await;
    });

    // Large enough to need many segmented transmits and the congestion window.
    let data: Vec<u8> = (0..4 << 20).map(|i: u32| i as u8).collect();
    let conn = client
        .connect((server_ip, 4433).into(), "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&data).await.unwrap();
    send.finish().unwrap();
    let echoed = recv.read_to_end(usize::MAX).await.unwrap();
    assert!(echoed == data, "echo differs from what was sent");
    conn.close(0u32.into(), b"done");
    echo.await.unwrap();
}

/// A thread outside the runtime sends a stream with `write_chunks_now`, which seals on the crypto
/// device once the connection has updated its keys, and the peer opens every packet.
async fn sends_through_the_engine(server: &Endpoint, client: &Endpoint, device: &dpdk::Device) {
    let address = server.local_addr().unwrap();
    let (sender, receiver) = tokio::join!(
        async { server.accept().await.unwrap().await.unwrap() },
        async { client.connect(address, "localhost").unwrap().await.unwrap() }
    );
    // The first keys last 10 to 1,000 packets, so most of this goes under later ones
    let data: Vec<u8> = (0..8 << 20).map(|i: u32| (i % 251) as u8).collect();
    let payload = bytes::Bytes::from(data.clone());
    let mut send = sender.open_uni().await.unwrap();
    let thread = std::thread::spawn(move || {
        for object in (0..payload.len()).step_by(16 << 10) {
            let mut rest = [payload.slice(object..object + (16 << 10))];
            while !rest[0].is_empty() {
                if send.write_chunks_now(&mut rest).unwrap().bytes == 0 {
                    std::thread::sleep(Duration::from_millis(1)); // flow control
                }
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        send.finish().unwrap();
        sender
    });
    let mut recv = receiver.accept_uni().await.unwrap();
    assert!(recv.read_to_end(usize::MAX).await.unwrap() == data);
    let sender = thread.join().unwrap();
    let sent = sender.stats().udp_tx.datagrams;
    let sealed = device.engine_sealed();
    assert!(sealed > sent / 2, "the engine sealed {sealed} of {sent}");
    // A packet that passed those on the engine would have made some look lost
    assert_eq!(sender.stats().path.lost_packets, 0, "of {sent} sent");
}

/// An endpoint answers `BURST` datagrams while its runtime's only worker is blocked, or with
/// a `turn`, in the first turn its task gets.
fn answers_a_burst(
    config: ServerConfig,
    server: &Arc<dpdk::Device>,
    client: &Arc<dpdk::Device>,
    port: u16,
    turn: Option<Duration>,
) {
    const BURST: usize = 512;
    let (release, blocked) = mpsc::channel::<()>();
    let (send_ready, ready) = mpsc::channel();
    let socket = server.bind(port, turn).unwrap();
    let busy = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            // One task poll for each of the main future's, so its yield is one turn.
            .event_interval(1)
            .build()
            .unwrap()
            .block_on(async {
                let endpoint = Endpoint::new_with_abstract_socket(
                    EndpointConfig::default(),
                    Some(config),
                    socket,
                    Arc::new(TokioRuntime),
                )
                .unwrap();
                send_ready.send(()).unwrap();
                let _ = blocked.recv();
                tokio::task::yield_now().await;
                drop(endpoint);
            })
    });
    ready.recv().unwrap();

    // A version the server does not know, which the endpoint itself answers.
    let mut packet = [0u8; 1200];
    packet[..6].copy_from_slice(&[0xc0, 0x0a, 0x1a, 0x2a, 0x3a, 8]);
    packet[14] = 8;
    let socket = client.bind(port + 1000, None).unwrap();
    for _ in 0..BURST {
        socket
            .try_send(&Transmit {
                destination: (Ipv4Addr::new(10, 0, 0, 1), port).into(),
                ecn: None,
                contents: &packet,
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
    }
    let mut buf = [0u8; 2048];
    let mut answered = |wait: Duration| {
        let mut meta = [RecvMeta::default()];
        let deadline = Instant::now() + wait;
        let mut answers = 0;
        while answers < BURST && Instant::now() < deadline {
            match socket.poll_recv(
                &mut Context::from_waker(Waker::noop()),
                &mut [IoSliceMut::new(&mut buf)],
                &mut meta,
            ) {
                Poll::Ready(r) => {
                    assert_eq!(r.unwrap(), 1);
                    assert_eq!(buf[1..5], [0; 4], "not a version negotiation packet");
                    answers += meta[0].len.div_ceil(meta[0].stride);
                }
                Poll::Pending => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        answers
    };
    if turn.is_some() {
        // Long enough for the burst to reach the socket's inbox.
        assert_eq!(
            answered(Duration::from_millis(200)),
            0,
            "received off the runtime"
        );
        release.send(()).unwrap();
        busy.join().unwrap();
        assert_eq!(answered(Duration::from_secs(5)), BURST, "in one turn");
    } else {
        assert_eq!(
            answered(Duration::from_secs(5)),
            BURST,
            "from a busy runtime"
        );
        release.send(()).unwrap();
        busy.join().unwrap();
    }
}
