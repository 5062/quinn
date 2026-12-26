//! A Quinn socket over a DPDK port, so an endpoint sends and receives without the
//! kernel's UDP stack.
//!
//! Ethernet, IPv4, and UDP headers are built and parsed here; the NIC computes
//! their checksums where its driver offers to. The socket answers
//! ARP requests for its address and learns each peer's MAC address from the
//! frames it receives, so a server needs no ARP table; a socket that sends first
//! needs a gateway MAC. The port should be a NIC port dedicated to the bench:
//! no flow rules isolate the socket's traffic from the kernel's. One polling thread per port
//! busy-reads the receive queue on DPDK's main lcore (`-l`) and hands datagrams
//! to the bound sockets. Each endpoint takes them from its socket on a thread of its
//! own: one task receives for every connection, and among thousands of others on a
//! busy runtime it runs too rarely to keep the socket's inbox from filling. Where the
//! runtime has time to spare, a task with longer turns than quinn's usual costs less CPU
//! (`QUINN_DPDK_RECEIVE_TURN_US`). A send writes its frames straight into DPDK's packet
//! buffers and goes out on the sending thread's own transmit queue; threads share
//! queues, each under its own lock, only when there are more of them.
//!
//! Where DPDK's arguments also give it a crypto device that has AES-GCM, such as a
//! BlueField-3's (`-a DEVICE,class=crypto:eth,algo=1`), `SendStream::write_chunks_now` seals on
//! it instead of on the calling thread. See [`Engine`]. With `QUINN_DPDK_ENGINE=1` it drives
//! the engine of the port's BlueField-3 itself, which costs the CPU less: see `dpdk/engine.c`.
//!
//! Built only with `QUINN_BUILD_DPDK=1` in the build environment, which needs
//! DPDK and rdma-core through `pkg-config` (libdpdk, libmlx5, libibverbs).
//!
//! [`TokioRuntime`](super::TokioRuntime) returns this socket from
//! `wrap_udp_socket` when `QUINN_DPDK_EAL` is set, so an application that builds
//! its endpoint through the runtime needs no changes. See [`from_env`].

use std::{
    collections::{HashMap, VecDeque},
    ffi::{CStr, CString, c_char, c_int, c_void},
    fmt,
    future::Future,
    io,
    io::IoSliceMut,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroU64,
    pin::Pin,
    ptr, slice,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::{Duration, Instant},
};

use bytes::Bytes;
use proto::{UnsealedPacket, crypto::SealingKeys};
use udp::{EcnCodepoint, RecvMeta, Transmit};

use super::{AsyncUdpSocket, UdpPoller};

/// Bytes reserved per frame in the copy buffers: longer frames are truncated on
/// receive and refused on send.
const STRIDE: usize = 2048;
/// Frames per receive or transmit burst, matching the shim's limit.
const BURST: usize = 64;
const HEADERS: usize = 14 + 20 + 8;
/// The AEAD tag's length.
const TAG: usize = 16;
/// Seals a queue pair holds, matching the shim's.
const SEAL_DEPTH: usize = 256;
/// What `dpdk/engine.c` lays out: a lane's pieces, the slots joined to each, the size of both,
/// and where a slot has its headers for the wire and its own part of the packet.
const PIECES: usize = 256;
const COPIES: usize = 4;
const PIECE: usize = 1536;
const SLOT: usize = 2048;
const SLOT_WIRE: usize = 64;
const SLOT_HEAD: std::ops::Range<usize> = 192..320;
/// How long a queue pair's sender may leave seals uncollected before the polling thread
/// collects them: longer than a sender takes from one copy to the next, so that this happens
/// only to the last copies of a run.
const SEAL_IDLE_US: u64 = 50;
/// Datagrams a socket holds before new ones are dropped, like a socket buffer.
const INBOX_LIMIT: usize = 8192;
/// How often the polling thread logs the drop counts, when they have changed.
const DROP_REPORT_INTERVAL: Duration = Duration::from_secs(1);

mod ffi {
    use std::ffi::{c_char, c_int, c_void};

    extern "C" {
        pub(super) fn qd_init(argc: c_int, argv: *mut *mut c_char) -> c_int;
        pub(super) fn qd_pin_main_lcore() -> c_int;
        pub(super) fn qd_thread_register();
        pub(super) fn qd_port_start(
            port: u16,
            tx_queues: *mut u16,
            mac: *mut u8,
            csum_offload: *mut u8,
        ) -> c_int;
        pub(super) fn qd_ring_pair(a: *mut u16, b: *mut u16) -> c_int;
        pub(super) fn qd_rx(port: u16, buf: *mut u8, stride: u16, lens: *mut u16, max: u16) -> u16;
        pub(super) fn qd_tx_alloc(
            port: u16,
            lens: *const u16,
            n: u16,
            csum_offload: c_int,
            mbufs: *mut *mut c_void,
            data: *mut *mut u8,
        ) -> c_int;
        pub(super) fn qd_tx_send(port: u16, queue: u16, mbufs: *mut *mut c_void, n: u16) -> u16;
        pub(super) fn qd_port_drops(port: u16, out: *mut u64) -> c_int;
        pub(super) fn qd_seal_open(queues: u16) -> c_int;
        pub(super) fn qd_seal_name() -> *const c_char;
        pub(super) fn qd_seal_session(key: *const u8, len: u16, header_len: u16) -> *mut c_void;
        pub(super) fn qd_seal_session_free(session: *mut c_void);
        pub(super) fn qd_seal_post(queue: u16, seals: *const Seal, n: u16) -> u16;
        pub(super) fn qd_seal_collect(queue: u16, mbufs: *mut *mut c_void, sealed: *mut u8) -> u16;
        pub(super) fn qd_tx_free(mbufs: *mut *mut c_void, n: u16);
        pub(super) fn qd_engine_open(
            port: u16,
            lanes: u16,
            slots: *mut *mut u8,
            pieces: *mut *mut u8,
        ) -> c_int;
        pub(super) fn qd_engine_key(key: *const u8, header_key: *const u8, len: u16)
        -> *mut c_void;
        pub(super) fn qd_engine_key_free(key: *mut c_void);
        pub(super) fn qd_engine_key_prefetch(key: *const c_void);
        pub(super) fn qd_engine_post(lane: u16, packets: *const Prepared, n: u16);
        pub(super) fn qd_engine_turn(lane: u16, sent: *mut u64, done: *mut u64) -> u32;
        #[cfg(all(test, target_arch = "aarch64"))]
        pub(super) fn qd_engine_protect(
            key: *const u8,
            header_key: *const u8,
            len: c_int,
            nonce: *const u8,
            payload: *const u8,
            header: *mut u8,
            header_len: c_int,
        );
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct Prepared {
        pub(super) key: *const c_void,
        pub(super) slot: u16,
        pub(super) header_len: u16,
        pub(super) head_len: u16,
        pub(super) tail_len: u16,
        pub(super) nonce: [u8; 12],
    }

    impl Prepared {
        pub(super) const NONE: Self = Self {
            key: std::ptr::null(),
            slot: 0,
            header_len: 0,
            head_len: 0,
            tail_len: 0,
            nonce: [0; 12],
        };
    }

    #[repr(C)]
    pub(super) struct Seal {
        pub(super) session: *mut c_void,
        pub(super) mbuf: *mut c_void,
        pub(super) header_offset: u32,
        pub(super) header_len: u32,
        pub(super) payload_len: u32,
        pub(super) nonce: [u8; 12],
    }

    impl Seal {
        pub(super) const NONE: Self = Self {
            session: std::ptr::null_mut(),
            mbuf: std::ptr::null_mut(),
            header_offset: 0,
            header_len: 0,
            payload_len: 0,
            nonce: [0; 12],
        };
    }
}

static NEXT_TX_QUEUE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// This thread's transmit queue, modulo a device's queue count: threads take
    /// queues in the order they first send. Taking one also gets the thread a packet cache.
    static TX_QUEUE: usize = {
        unsafe { ffi::qd_thread_register() };
        NEXT_TX_QUEUE.fetch_add(1, Ordering::Relaxed)
    };
}

fn check(rc: c_int) -> io::Result<()> {
    match rc {
        0.. => Ok(()),
        _ => Err(io::Error::from_raw_os_error(-rc)),
    }
}

/// Runs an endpoint's `driver` on a thread of its own until the endpoint is done.
pub(crate) fn spawn_receiver(driver: impl Future<Output = ()> + Send + 'static) -> io::Result<()> {
    struct Unpark(thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    thread::Builder::new()
        .name("quinn-receive".into())
        .spawn(move || {
            let waker = Arc::new(Unpark(thread::current())).into();
            let mut cx = Context::from_waker(&waker);
            let mut driver = std::pin::pin!(driver);
            while driver.as_mut().poll(&mut cx).is_pending() {
                thread::park();
            }
        })?;
    Ok(())
}

static INITIALIZED: Mutex<bool> = Mutex::new(false);

/// Initializes DPDK's environment with `args` (`args[0]` is the program name).
/// Later calls do nothing, since DPDK initializes once per process.
pub fn init(args: &[&str]) -> io::Result<()> {
    let mut done = INITIALIZED.lock().unwrap();
    if *done {
        return Ok(());
    }
    let args = args
        .iter()
        .map(|a| CString::new(*a).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e)))
        .collect::<io::Result<Vec<_>>>()?;
    // DPDK may keep pointers into argv, so the strings live for the process.
    let mut argv: Vec<*mut c_char> = args.into_iter().map(CString::into_raw).collect();
    check(unsafe { ffi::qd_init(argv.len() as c_int, argv.as_mut_ptr()) })?;
    std::mem::forget(argv);
    *done = true;
    Ok(())
}

/// Builds the socket `wrap_udp_socket` returns when `QUINN_DPDK_EAL` is set.
///
/// - `QUINN_DPDK_EAL`: DPDK's arguments, separated by spaces.
/// - `QUINN_DPDK_PORT`: the DPDK port ID, 0 by default.
/// - `QUINN_DPDK_ADDR`: the IPv4 address this host answers on.
/// - `QUINN_DPDK_GATEWAY_MAC`: where to send to a peer not heard from yet.
/// - `QUINN_DPDK_TX_QUEUES`: transmit queues, instead of `tx_queues`, for threads outside
///   the runtime that send too (`SendStream::write_chunks_now`).
/// - `QUINN_DPDK_ENGINE`: with `1`, seal what those threads send on the port's AES-GCM engine,
///   which a BlueField-3 has, through queues of this socket's own instead of a DPDK crypto
///   device. The process needs `CAP_NET_RAW` and `CAP_SYS_RAWIO`.
/// - `QUINN_DPDK_RECEIVE_TURN_US`: receive in a task on the runtime, for up to this many
///   microseconds at a time, instead of on a thread.
///
/// The socket takes `socket`'s UDP port and keeps `socket` open so the kernel
/// does not hand that port to anyone else. The device that the first call starts
/// gets `tx_queues` transmit queues, one per thread expected to send.
pub(super) fn from_env(
    socket: std::net::UdpSocket,
    tx_queues: u16,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    static DEVICE: Mutex<Option<Arc<Device>>> = Mutex::new(None);
    let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_owned());
    let mut device = DEVICE.lock().unwrap();
    let device = match &*device {
        Some(d) => d.clone(),
        None => {
            let eal = std::env::var("QUINN_DPDK_EAL").unwrap_or_default();
            let mut args = vec!["quinn"];
            args.extend(eal.split_whitespace());
            init(&args)?;
            let port = match std::env::var("QUINN_DPDK_PORT") {
                Ok(p) => p
                    .parse()
                    .map_err(|_| invalid("QUINN_DPDK_PORT is not a port ID"))?,
                Err(_) => 0,
            };
            let ip = std::env::var("QUINN_DPDK_ADDR")
                .map_err(|_| invalid("QUINN_DPDK_ADDR is required with QUINN_DPDK_EAL"))?
                .parse()
                .map_err(|_| invalid("QUINN_DPDK_ADDR is not an IPv4 address"))?;
            let gateway = match std::env::var("QUINN_DPDK_GATEWAY_MAC") {
                Ok(m) => Some(parse_mac(&m).ok_or_else(|| invalid("bad QUINN_DPDK_GATEWAY_MAC"))?),
                Err(_) => None,
            };
            let tx_queues = match std::env::var("QUINN_DPDK_TX_QUEUES") {
                Ok(q) => q
                    .parse()
                    .map_err(|_| invalid("QUINN_DPDK_TX_QUEUES is not a queue count"))?,
                Err(_) => tx_queues,
            };
            device
                .insert(Device::start(port, ip, gateway, tx_queues)?)
                .clone()
        }
    };
    let receive_turn = match std::env::var("QUINN_DPDK_RECEIVE_TURN_US") {
        Ok(t) => Some(Duration::from_micros(
            t.parse::<NonZeroU64>()
                .map_err(|_| invalid("QUINN_DPDK_RECEIVE_TURN_US is not a time above 0"))?
                .get(),
        )),
        Err(_) => None,
    };
    let local = socket.local_addr()?;
    let socket = device.bind_kernel(local.port(), local.is_ipv6(), receive_turn, Some(socket))?;
    Ok(socket)
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut mac = [0; 6];
    let mut parts = s.split(':');
    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// A started DPDK port, shared by the sockets bound to it.
pub struct Device {
    port: u16,
    mac: [u8; 6],
    ip: Ipv4Addr,
    gateway: Option<[u8; 6]>,
    /// The NIC computes the IPv4 and UDP checksums of the datagrams sent.
    checksum_offload: bool,
    /// One lock per transmit queue, since a DPDK transmit queue is not thread safe.
    tx: Box<[Mutex<()>]>,
    sockets: Mutex<HashMap<u16, Arc<Inbox>>>,
    neighbors: RwLock<HashMap<Ipv4Addr, [u8; 6]>>,
    /// Frames to send dropped because the mbuf pool ran short.
    tx_no_mbuf: AtomicU64,
    /// Frames to send dropped because their transmit queue was full.
    tx_queue_full: AtomicU64,
    /// Received datagrams dropped because their socket's inbox was full.
    rx_inbox_full: AtomicU64,
    engine: Option<Engine>,
}

/// The crypto device, with a queue pair for each transmit queue.
///
/// A sender writes a stream's packets into their frames unsealed, posts them, and goes on to
/// its next stream; it finishes and sends what the engine has sealed by then after each post.
/// Seals left when a sender stops are finished by the polling thread, or by their connection's
/// driver when it has a packet of its own to send, which must not pass them.
struct Engine {
    /// `dpdk/engine.c` drives the engine, and not DPDK's crypto device.
    direct: bool,
    lanes: Box<[Lane]>,
    started: Instant,
    /// Packets sealed, those of them the polling thread or a driver collected, and those
    /// dropped because the engine refused or failed them.
    sealed: AtomicU64,
    swept: AtomicU64,
    failed: AtomicU64,
}

/// A lane's packets on an engine that `dpdk/engine.c` drives.
#[derive(Default)]
struct Direct {
    slots: Memory,
    pieces: Memory,
    /// For each slot, how many packets had been posted after the last one in it.
    used: Box<[u64]>,
    /// The data in each piece, if other packets may share it. Holding it keeps its address
    /// from being given to other data.
    // shortcut: a piece keeps the whole object its data is from until other data takes the
    // piece, up to PIECES objects a lane; copy a tag instead if objects of megabytes come.
    held: Box<[Option<Bytes>]>,
    /// The slot to use next of each piece.
    next: Box<[u8]>,
    /// The piece used last for data nobody shares.
    spare: usize,
    /// What each post gave the engine and is not sent, oldest first: `posted` after it, its
    /// packets, and their key.
    posts: VecDeque<(u64, usize, Arc<EngineKey>)>,
    /// Packets posted so far, and those the NIC is done with.
    posted: u64,
    freed: u64,
    /// The device failed a request, which stops the lane for good.
    dead: bool,
}

/// Memory the engine and the NIC use too.
struct Memory(*mut u8);

impl Default for Memory {
    fn default() -> Self {
        Self(ptr::null_mut())
    }
}

// Only whoever holds the lane's lock uses it.
unsafe impl Send for Memory {}

#[derive(Default)]
struct Lane {
    /// The lock for the queue pair too.
    seals: Mutex<Seals>,
    /// Whether there are any, and when the last was posted, in microseconds since
    /// [`Engine::started`].
    busy: AtomicBool,
    posted_us: AtomicU64,
}

/// A lane's frames posted and not sent, oldest first.
#[derive(Default)]
struct Seals {
    frames: VecDeque<Posted>,
    /// How many of them, from the front, the engine has finished.
    done: usize,
    /// With [`Engine::direct`], instead of those.
    direct: Direct,
}

/// A frame on the engine.
struct Posted {
    /// Null once the engine has failed to seal it.
    mbuf: *mut c_void,
    data: *mut u8,
    len: usize,
    header_len: usize,
    key: Arc<EngineKey>,
    /// Whether it ends its burst, which is sent whole: the peer acknowledges what it reads at
    /// once, so a burst sent in parts costs it and this host more acknowledgements.
    last: bool,
}

// The mbuf belongs to whoever holds the lane's lock.
unsafe impl Send for Posted {}

/// Data that packets may leave out, and the offset it has in their stream.
#[derive(Default)]
pub(crate) struct Shared {
    pub(crate) data: Bytes,
    pub(crate) offset: u64,
}

impl Shared {
    /// The part of the stream that it is
    pub(crate) fn range(&self) -> std::ops::Range<u64> {
        self.offset..self.offset + self.data.len() as u64
    }

    /// The data at `range` of the stream, or none if that is empty.
    fn get(&self, range: &std::ops::Range<u64>) -> &[u8] {
        if range.is_empty() {
            return &[];
        }
        &self.data[(range.start - self.offset) as usize..(range.end - self.offset) as usize]
    }
}

/// One connection's 1-RTT key for one key phase, on the engine.
pub(crate) struct EngineKey {
    keys: SealingKeys,
    /// A session for each header length met, which a session fixes.
    sessions: Mutex<Vec<(usize, *mut c_void)>>,
    /// With [`Engine::direct`], instead of those: null if it was refused.
    direct: OnceLock<*mut c_void>,
    refused: AtomicBool,
    /// Packets under this key that the engine still has, and the lane they are on.
    pending: AtomicUsize,
    lane: AtomicUsize,
}

// DPDK sessions may be used from any thread.
unsafe impl Send for EngineKey {}
unsafe impl Sync for EngineKey {}

impl EngineKey {
    pub(crate) fn new(keys: SealingKeys) -> Self {
        Self {
            keys,
            sessions: Mutex::default(),
            direct: OnceLock::new(),
            refused: AtomicBool::new(false),
            pending: AtomicUsize::new(0),
            lane: AtomicUsize::new(0),
        }
    }

    /// Whether the engine refused this key, so its connection should seal in software.
    pub(crate) fn refused(&self) -> bool {
        self.refused.load(Ordering::Relaxed)
    }

    /// The session for headers of `header_len` bytes, made the first time, which takes the
    /// device tens of microseconds.
    fn session(&self, header_len: usize) -> Option<*mut c_void> {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(&(_, session)) = sessions.iter().find(|(len, _)| *len == header_len) {
            return Some(session);
        }
        let key = &self.keys.key;
        let session =
            unsafe { ffi::qd_seal_session(key.as_ptr(), key.len() as u16, header_len as u16) };
        if session.is_null() {
            self.refuse();
            return None;
        }
        sessions.push((header_len, session));
        Some(session)
    }

    /// The key as `dpdk/engine.c` has it, made the first time.
    fn direct(&self) -> Option<*const c_void> {
        let key = *self.direct.get_or_init(|| {
            let (key, header_key) = (&self.keys.key, &self.keys.header_key);
            let key =
                unsafe { ffi::qd_engine_key(key.as_ptr(), header_key.as_ptr(), key.len() as u16) };
            if key.is_null() {
                self.refuse();
            }
            key
        });
        (!key.is_null()).then_some(key.cast_const())
    }

    /// Fetches the key into the CPU's caches ahead of its use.
    pub(crate) fn prefetch(&self) {
        if let Some(key) = self.direct.get().filter(|key| !key.is_null()) {
            unsafe { ffi::qd_engine_key_prefetch(*key) };
        }
    }

    fn refuse(&self) {
        if !self.refused.swap(true, Ordering::Relaxed) {
            tracing::warn!("the crypto device refused a key; sealing in software");
        }
    }
}

impl Drop for EngineKey {
    fn drop(&mut self) {
        for (_, session) in self.sessions.get_mut().unwrap().drain(..) {
            unsafe { ffi::qd_seal_session_free(session) };
        }
        if let Some(&key) = self.direct.get().filter(|key| !key.is_null()) {
            unsafe { ffi::qd_engine_key_free(key) };
        }
    }
}

impl fmt::Debug for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Device")
            .field("port", &self.port)
            .field("ip", &self.ip)
            .finish_non_exhaustive()
    }
}

impl Device {
    /// Starts DPDK port `port` answering on `ip`, and its polling thread, which
    /// runs for the rest of the process. Call [`init`] first.
    ///
    /// The port gets `tx_queues` transmit queues, or as many as its driver has
    /// if fewer, so that many sending threads never wait on one another. The NIC
    /// computes the IPv4 and UDP checksums if its driver offers to.
    pub fn start(
        port: u16,
        ip: Ipv4Addr,
        gateway: Option<[u8; 6]>,
        tx_queues: u16,
    ) -> io::Result<Arc<Self>> {
        let mut mac = [0; 6];
        let mut queues = tx_queues;
        let mut offload = 0;
        check(unsafe { ffi::qd_port_start(port, &mut queues, mac.as_mut_ptr(), &mut offload) })?;
        let checksum_offload = offload != 0;
        let device = Arc::new(Self {
            port,
            mac,
            ip,
            gateway,
            checksum_offload,
            tx: (0..queues).map(|_| Mutex::new(())).collect(),
            sockets: Mutex::new(HashMap::new()),
            neighbors: RwLock::new(HashMap::new()),
            tx_no_mbuf: AtomicU64::new(0),
            tx_queue_full: AtomicU64::new(0),
            rx_inbox_full: AtomicU64::new(0),
            engine: Engine::open(port, queues)?,
        });
        // Fewer queues than threads means threads wait on one another, and
        // software checksums cost CPU per frame, so those cases pass relay log
        // filters that hide quinn's info messages.
        let checksum = if checksum_offload { "nic" } else { "software" };
        if queues < tx_queues {
            tracing::warn!(
                port,
                tx_queues = queues,
                requested = tx_queues,
                checksum,
                "DPDK port started with fewer TX queues than requested"
            );
        } else if !checksum_offload {
            tracing::warn!(
                port,
                tx_queues = queues,
                checksum,
                "DPDK port started without TX checksum offload"
            );
        } else {
            tracing::info!(port, tx_queues = queues, checksum, "DPDK port started");
        }
        let polled = device.clone();
        thread::Builder::new()
            .name(format!("quinn-dpdk-{port}"))
            .spawn(move || polled.poll())?;
        Ok(device)
    }

    /// Creates two ports wired back to back, for tests without a NIC.
    pub fn ring_pair() -> io::Result<(u16, u16)> {
        let (mut a, mut b) = (0, 0);
        check(unsafe { ffi::qd_ring_pair(&mut a, &mut b) })?;
        Ok((a, b))
    }

    /// Binds a socket to UDP port `port` on this device. Its endpoint receives in a task
    /// on the runtime for up to `receive_turn` at a time, or on a thread if that is `None`.
    pub fn bind(
        self: &Arc<Self>,
        port: u16,
        receive_turn: Option<Duration>,
    ) -> io::Result<Arc<DpdkSocket>> {
        self.bind_kernel(port, false, receive_turn, None)
    }

    fn bind_kernel(
        self: &Arc<Self>,
        port: u16,
        ipv6: bool,
        receive_turn: Option<Duration>,
        kernel: Option<std::net::UdpSocket>,
    ) -> io::Result<Arc<DpdkSocket>> {
        let inbox = Arc::new(Inbox::default());
        let mut sockets = self.sockets.lock().unwrap();
        if sockets.contains_key(&port) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        sockets.insert(port, inbox.clone());
        Ok(Arc::new(DpdkSocket {
            device: self.clone(),
            inbox,
            port,
            ipv6,
            receive_turn,
            kernel,
        }))
    }

    fn poll(&self) {
        // Busy polling would starve whatever else shares its CPU, so it takes the
        // main lcore that DPDK's arguments name, apart from the application's threads.
        if let Err(e) = check(unsafe { ffi::qd_pin_main_lcore() }) {
            tracing::warn!("DPDK polling thread keeps the application's CPUs: {e}");
        }
        let mut buf = vec![0u8; STRIDE * BURST];
        let mut lens = [0u16; BURST];
        let mut reported = [0; 6];
        let mut sealed = 0;
        let mut next_report = Instant::now() + DROP_REPORT_INTERVAL;
        loop {
            if Instant::now() >= next_report {
                next_report += DROP_REPORT_INTERVAL;
                self.report_drops(&mut reported);
                self.report_engine(&mut sealed);
            }
            self.sweep();
            let n = unsafe {
                ffi::qd_rx(
                    self.port,
                    buf.as_mut_ptr(),
                    STRIDE as u16,
                    lens.as_mut_ptr(),
                    BURST as u16,
                )
            } as usize;
            if n == 0 {
                std::hint::spin_loop();
                continue;
            }
            let at = quic_trace::global().now_ns_if_enabled();
            for (i, &len) in lens[..n].iter().enumerate() {
                let frame = &buf[i * STRIDE..i * STRIDE + len as usize];
                if let Some(frame) = parse(frame) {
                    self.deliver(frame, at);
                } else if let Some((reply, asker, asker_mac)) = arp_reply(frame, self.mac, self.ip)
                {
                    self.neighbors.write().unwrap().insert(asker, asker_mac);
                    self.transmit(&[reply.len() as u16], false, |frame| {
                        frame.copy_from_slice(&reply)
                    });
                }
            }
        }
    }

    /// Logs every drop count since the port started, if any changed since
    /// `last`. The totals are cumulative, so a killed relay's last line holds them.
    fn report_drops(&self, last: &mut [u64; 6]) {
        // The NIC's counts keep their last values if the driver cannot read them.
        let mut nic: [u64; 3] = last[3..].try_into().unwrap();
        let _ = unsafe { ffi::qd_port_drops(self.port, nic.as_mut_ptr()) };
        let now = [
            self.tx_no_mbuf.load(Ordering::Relaxed),
            self.tx_queue_full.load(Ordering::Relaxed),
            self.rx_inbox_full.load(Ordering::Relaxed),
            nic[0],
            nic[1],
            nic[2],
        ];
        if now == *last {
            return;
        }
        *last = now;
        let [
            tx_no_mbuf,
            tx_queue_full,
            rx_inbox_full,
            rx_missed,
            rx_no_mbuf,
            tx_errors,
        ] = now;
        tracing::warn!(
            port = self.port,
            tx_no_mbuf,
            tx_queue_full,
            rx_inbox_full,
            rx_missed,
            rx_no_mbuf,
            tx_errors,
            "DPDK drops since the port started"
        );
    }

    /// Sends one frame per entry of `lens`, which `fill` writes straight into the
    /// NIC's buffers, asking the NIC for their checksums with `csum_offload` (see
    /// [`write`]). Frames the pool or queue has no room for are dropped and
    /// counted, like a full socket buffer; quinn recovers them as loss.
    fn transmit(&self, lens: &[u16], csum_offload: bool, mut fill: impl FnMut(&mut [u8])) {
        let Some((mut mbufs, data)) = self.alloc(lens, csum_offload) else {
            return;
        };
        for (i, &len) in lens.iter().enumerate() {
            // qd_tx_alloc gave each mbuf `len` bytes of data that nothing else holds.
            fill(unsafe { slice::from_raw_parts_mut(data[i], len.into()) });
        }
        let queue = TX_QUEUE.with(|q| *q) % self.tx.len();
        self.send(queue, &mut mbufs[..lens.len()]);
    }

    /// Takes an mbuf from the pool for each entry of `lens`, and the data of each, or counts
    /// the frames as dropped if the pool is short.
    fn alloc(
        &self,
        lens: &[u16],
        csum_offload: bool,
    ) -> Option<([*mut c_void; BURST], [*mut u8; BURST])> {
        assert!(lens.len() <= BURST);
        let mut mbufs = [ptr::null_mut::<c_void>(); BURST];
        let mut data = [ptr::null_mut::<u8>(); BURST];
        let n = lens.len() as u16;
        let rc = unsafe {
            ffi::qd_tx_alloc(
                self.port,
                lens.as_ptr(),
                n,
                csum_offload.into(),
                mbufs.as_mut_ptr(),
                data.as_mut_ptr(),
            )
        };
        if rc != 0 {
            self.tx_no_mbuf.fetch_add(n.into(), Ordering::Relaxed);
            return None;
        }
        Some((mbufs, data))
    }

    /// Sends `mbufs` on transmit queue `queue`, counting those it has no room for as dropped.
    fn send(&self, queue: usize, mbufs: &mut [*mut c_void]) {
        let n = mbufs.len() as u16;
        let sent = {
            let _tx = self.tx[queue].lock().unwrap();
            unsafe { ffi::qd_tx_send(self.port, queue as u16, mbufs.as_mut_ptr(), n) }
        };
        if sent < n {
            self.tx_queue_full
                .fetch_add((n - sent).into(), Ordering::Relaxed);
        }
    }

    /// Writes `packets` of `buf` into frames, posts them to the engine under `key`, then sends
    /// what it has sealed by now of this thread's. What the engine or the pool refuses is
    /// dropped and counted; quinn recovers it as loss.
    fn seal(
        &self,
        engine: &Engine,
        header: &Header,
        buf: &[u8],
        shared: &Shared,
        packets: &[UnsealedPacket],
        key: &Arc<EngineKey>,
    ) {
        let queue = TX_QUEUE.with(|q| *q) % self.tx.len();
        let lane = &engine.lanes[queue];
        if engine.direct {
            for packets in packets.chunks(BURST) {
                self.seal_direct(engine, queue, header, buf, shared, packets, key);
            }
            return;
        }
        for packets in packets.chunks(BURST) {
            let n = packets.len();
            let mut sessions = [ptr::null_mut::<c_void>(); BURST];
            let mut lens = [0u16; BURST];
            for (i, packet) in packets.iter().enumerate() {
                let Some(session) = key.session(packet.header_len) else {
                    engine.failed.fetch_add(n as u64, Ordering::Relaxed);
                    return;
                };
                sessions[i] = session;
                lens[i] = (HEADERS + packet.datagram.len()) as u16;
            }
            let Some((mut mbufs, data)) = self.alloc(&lens[..n], self.checksum_offload) else {
                continue;
            };
            let asked: [ffi::Seal; BURST] = std::array::from_fn(|i| {
                let Some(packet) = packets.get(i) else {
                    return ffi::Seal::NONE;
                };
                // As in `transmit`
                let frame = unsafe { slice::from_raw_parts_mut(data[i], lens[i].into()) };
                write(frame, header, &buf[packet.datagram.clone()], true);
                ffi::Seal {
                    session: sessions[i],
                    mbuf: mbufs[i],
                    header_offset: HEADERS as u32,
                    header_len: packet.header_len as u32,
                    payload_len: (packet.datagram.len() - packet.header_len - TAG) as u32,
                    nonce: key.keys.nonce(packet.number),
                }
            });

            let mut seals = lane.seals.lock().unwrap();
            while seals.frames.len() + n > SEAL_DEPTH {
                self.collect(engine, queue, &mut seals);
            }
            let taken = unsafe { ffi::qd_seal_post(queue as u16, asked.as_ptr(), n as u16) };
            let taken = usize::from(taken);
            if taken < n {
                unsafe { ffi::qd_tx_free(mbufs[taken..].as_mut_ptr(), (n - taken) as u16) };
                engine
                    .failed
                    .fetch_add((n - taken) as u64, Ordering::Relaxed);
            }
            key.lane.store(queue, Ordering::Relaxed);
            key.pending.fetch_add(taken, Ordering::Release);
            seals.frames.extend((0..taken).map(|i| Posted {
                mbuf: mbufs[i],
                data: data[i],
                len: lens[i].into(),
                header_len: packets[i].header_len,
                key: key.clone(),
                last: i + 1 == taken,
            }));
            lane.posted_us.store(engine.now_us(), Ordering::Relaxed);
            lane.busy.store(!seals.frames.is_empty(), Ordering::Relaxed);
            self.collect(engine, queue, &mut seals);
        }
    }

    /// [`seal`](Self::seal) for [`Engine::direct`], for up to [`BURST`] packets. Copies what of
    /// `shared` no packet before had, and the packets' own bytes.
    #[allow(clippy::too_many_arguments)]
    fn seal_direct(
        &self,
        engine: &Engine,
        queue: usize,
        header: &Header,
        buf: &[u8],
        shared: &Shared,
        packets: &[UnsealedPacket],
        key: &Arc<EngineKey>,
    ) {
        let lane = &engine.lanes[queue];
        let mut seals = lane.seals.lock().unwrap();
        let lane_free = |seals: &mut Seals, posted: u64| {
            while seals.direct.freed < posted && !seals.direct.dead {
                self.collect(engine, queue, seals);
            }
        };
        let end = seals.direct.posted + packets.len() as u64;
        lane_free(&mut seals, end.saturating_sub(SEAL_DEPTH as u64));
        let Some(raw_key) = key.direct().filter(|_| !seals.direct.dead) else {
            key.refuse();
            engine
                .failed
                .fetch_add(packets.len() as u64, Ordering::Relaxed);
            return;
        };
        key.lane.store(queue, Ordering::Relaxed);
        let mut posts = [ffi::Prepared::NONE; BURST];
        let mut n = 0;
        for packet in packets {
            let datagram = &buf[packet.datagram.clone()];
            let tail = shared.get(&packet.left_out);
            let own = &datagram[..datagram.len() - TAG - tail.len()];
            let (head, rest) = own.split_at(own.len().min(SLOT_HEAD.len()));
            // Packets of one object are over 1,024 bytes apart in it, unless the path's MTU is
            // small, so each has a piece of its own
            let shares = rest.is_empty() && !tail.is_empty();
            let piece = if shares {
                let object = shared.data.as_ptr() as usize / 64;
                let at = tail.as_ptr() as usize - shared.data.as_ptr() as usize;
                object.wrapping_mul(0x9e37_79b9) / 1024 + at / 1024
            } else {
                seals.direct.spare += 1;
                seals.direct.spare
            } % PIECES;
            let held = seals.direct.held[piece].as_ref();
            let hit = shares
                && held.is_some_and(|h| h.as_ptr() == tail.as_ptr() && h.len() == tail.len());
            let slot = piece * COPIES + usize::from(seals.direct.next[piece]) % COPIES;
            let used = &seals.direct.used;
            let busy = match hit {
                true => used[slot],
                false => used[piece * COPIES..][..COPIES]
                    .iter()
                    .copied()
                    .max()
                    .unwrap(),
            };
            if busy > seals.direct.freed {
                // It may be in use by a packet before this one, so give those to the engine
                self.post_direct(engine, queue, &mut seals, &posts[..n], key);
                n = 0;
                lane_free(&mut seals, busy);
            }
            let direct = &mut seals.direct;
            if !hit {
                // Free, so neither the engine nor the NIC reads it
                let to = unsafe {
                    slice::from_raw_parts_mut(
                        direct.pieces.0.add((queue * PIECES + piece) * PIECE),
                        PIECE,
                    )
                };
                to[..rest.len()].copy_from_slice(rest);
                to[rest.len()..][..tail.len()].copy_from_slice(tail);
                direct.held[piece] = shares.then(|| shared.data.slice_ref(tail));
            }
            direct.next[piece] = direct.next[piece].wrapping_add(1);
            direct.used[slot] = direct.posted + n as u64 + 1;
            let to = unsafe {
                slice::from_raw_parts_mut(
                    direct.slots.0.add((queue * PIECES * COPIES + slot) * SLOT),
                    SLOT_HEAD.end,
                )
            };
            to[SLOT_HEAD.end - head.len()..].copy_from_slice(head);
            write_headers(&mut to[SLOT_WIRE..], header, datagram.len());
            posts[n] = ffi::Prepared {
                key: raw_key,
                slot: slot as u16,
                header_len: packet.header_len as u16,
                head_len: head.len() as u16,
                tail_len: (rest.len() + tail.len()) as u16,
                nonce: key.keys.nonce(packet.number),
            };
            n += 1;
        }
        self.post_direct(engine, queue, &mut seals, &posts[..n], key);
        self.collect(engine, queue, &mut seals);
    }

    fn post_direct(
        &self,
        engine: &Engine,
        queue: usize,
        seals: &mut Seals,
        posts: &[ffi::Prepared],
        key: &Arc<EngineKey>,
    ) {
        if posts.is_empty() {
            return;
        }
        unsafe { ffi::qd_engine_post(queue as u16, posts.as_ptr(), posts.len() as u16) };
        let direct = &mut seals.direct;
        direct.posted += posts.len() as u64;
        key.pending.fetch_add(posts.len(), Ordering::Release);
        direct
            .posts
            .push_back((direct.posted, posts.len(), key.clone()));
        let lane = &engine.lanes[queue];
        lane.posted_us.store(engine.now_us(), Ordering::Relaxed);
        lane.busy.store(true, Ordering::Relaxed);
    }

    /// [`collect`](Self::collect) for [`Engine::direct`].
    fn collect_direct(&self, engine: &Engine, queue: usize, direct: &mut Direct) -> usize {
        let mut sent = 0;
        let failed = unsafe { ffi::qd_engine_turn(queue as u16, &mut sent, &mut direct.freed) };
        if failed != 0 && !direct.dead {
            direct.dead = true;
            tracing::error!(
                queue,
                syndrome = format!("{:#06x}", failed & 0xffff),
                "the crypto engine failed a request; its connections seal in software"
            );
        }
        let mut n = 0;
        while (direct.posts.front()).is_some_and(|(end, ..)| *end <= sent || failed != 0) {
            let (_, packets, key) = direct.posts.pop_front().unwrap();
            if failed != 0 {
                // Loss recovery sends them again
                key.refuse();
                engine.failed.fetch_add(packets as u64, Ordering::Relaxed);
            }
            key.pending.fetch_sub(packets, Ordering::Release);
            n += packets;
        }
        if failed == 0 {
            engine.sealed.fetch_add(n as u64, Ordering::Relaxed);
        }
        let busy = !direct.posts.is_empty();
        engine.lanes[queue].busy.store(busy, Ordering::Relaxed);
        n
    }

    /// Finishes up to [`BURST`] frames the engine has sealed on lane `queue`, whose `seals` is
    /// locked, and sends the bursts that completes. Returns how many frames it sent.
    fn collect(&self, engine: &Engine, queue: usize, seals: &mut Seals) -> usize {
        if engine.direct {
            return self.collect_direct(engine, queue, &mut seals.direct);
        }
        let mut mbufs = [ptr::null_mut::<c_void>(); BURST];
        let mut sealed = [0u8; BURST];
        let n =
            unsafe { ffi::qd_seal_collect(queue as u16, mbufs.as_mut_ptr(), sealed.as_mut_ptr()) };
        let finished = seals.done..seals.done + usize::from(n);
        seals.done = finished.end;
        for (i, frame) in seals.frames.range_mut(finished).enumerate() {
            assert_eq!(
                frame.mbuf, mbufs[i],
                "the engine finished seals out of order"
            );
            if sealed[i] == 0 {
                unsafe { ffi::qd_tx_free(&mut mbufs[i], 1) };
                frame.mbuf = ptr::null_mut();
                engine.failed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // The engine is done with the mbuf, which only this lane holds.
            let data = unsafe { slice::from_raw_parts_mut(frame.data, frame.len) };
            let keys = &frame.key.keys;
            keys.protect_header(&mut data[HEADERS..], frame.header_len);
            if !self.checksum_offload {
                sum_in_software(data);
            }
        }

        let mut sent = 0;
        while let Some(last) = seals.frames.range(..seals.done).position(|f| f.last) {
            let mut kept = 0;
            for frame in seals.frames.range(..=last).filter(|f| !f.mbuf.is_null()) {
                mbufs[kept] = frame.mbuf;
                kept += 1;
            }
            self.send(queue, &mut mbufs[..kept]);
            engine.sealed.fetch_add(kept as u64, Ordering::Relaxed);
            for frame in seals.frames.drain(..=last) {
                // Once they are sent, so that a driver which finds none pending may send too
                frame.key.pending.fetch_sub(1, Ordering::Release);
            }
            seals.done -= last + 1;
            sent += last + 1;
        }
        engine.lanes[queue]
            .busy
            .store(!seals.frames.is_empty(), Ordering::Relaxed);
        sent
    }

    /// Finishes the seals that senders left when they stopped.
    fn sweep(&self) {
        let Some(engine) = &self.engine else { return };
        for (queue, lane) in engine.lanes.iter().enumerate() {
            if !lane.busy.load(Ordering::Relaxed)
                || engine.now_us() < lane.posted_us.load(Ordering::Relaxed) + SEAL_IDLE_US
            {
                continue;
            }
            // A sender or driver that holds it collects them itself
            if let Ok(mut seals) = lane.seals.try_lock() {
                let n = self.collect(engine, queue, &mut seals);
                engine.swept.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }

    /// Logs how much the engine sealed, if that changed since `last`.
    fn report_engine(&self, last: &mut u64) {
        let Some(engine) = &self.engine else { return };
        let sealed = engine.sealed.load(Ordering::Relaxed);
        if sealed != std::mem::replace(last, sealed) {
            tracing::info!(
                sealed,
                swept = engine.swept.load(Ordering::Relaxed),
                failed = engine.failed.load(Ordering::Relaxed),
                "packets on the crypto device since the port started"
            );
        }
    }

    /// Packets the crypto device sealed since the port started.
    pub fn engine_sealed(&self) -> u64 {
        self.engine
            .as_ref()
            .map_or(0, |e| e.sealed.load(Ordering::Relaxed))
    }

    fn deliver(&self, frame: Frame<'_>, at: Option<u64>) {
        if frame.dst_ip != self.ip || (frame.dst_mac != self.mac && frame.dst_mac != [0xff; 6]) {
            return;
        }
        // Sends read this map, so it is written only when a peer's MAC changes.
        let ip = *frame.src.ip();
        if self.neighbors.read().unwrap().get(&ip) != Some(&frame.src_mac) {
            self.neighbors.write().unwrap().insert(ip, frame.src_mac);
        }
        let Some(inbox) = self.sockets.lock().unwrap().get(&frame.dst_port).cloned() else {
            return;
        };
        let mut state = inbox.state.lock().unwrap();
        if state.queue.len() >= INBOX_LIMIT {
            self.rx_inbox_full.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // shortcut: one allocation per datagram; pool the buffers if it shows in profiles.
        state.queue.push_back(Datagram {
            src: frame.src,
            dst: frame.dst_ip,
            ecn: frame.ecn,
            data: frame.payload.to_vec(),
            at,
        });
        let waker = state.waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Engine {
    /// Opens the engine of port `port` if `QUINN_DPDK_ENGINE` asks for it, or else starts
    /// DPDK's crypto device, if it has one that no other port took.
    fn open(port: u16, queues: u16) -> io::Result<Option<Self>> {
        let mut lanes: Box<[Lane]> = (0..queues).map(|_| Lane::default()).collect();
        let direct = std::env::var("QUINN_DPDK_ENGINE").is_ok_and(|v| v == "1");
        if direct {
            let (mut slots, mut pieces) = (ptr::null_mut(), ptr::null_mut());
            check(unsafe { ffi::qd_engine_open(port, queues, &mut slots, &mut pieces) })?;
            for lane in &mut lanes {
                lane.seals.get_mut().unwrap().direct = Direct {
                    slots: Memory(slots),
                    pieces: Memory(pieces),
                    used: vec![0; PIECES * COPIES].into(),
                    held: vec![None; PIECES].into(),
                    next: vec![0; PIECES].into(),
                    ..Direct::default()
                };
            }
            tracing::info!(
                port,
                "sealing 1-RTT packets sent at once on the port's engine"
            );
        } else {
            match -unsafe { ffi::qd_seal_open(queues) } {
                0 => {}
                // ENODEV and EBUSY
                19 | 16 => return Ok(None),
                errno => return Err(io::Error::from_raw_os_error(errno)),
            }
            let name = unsafe { CStr::from_ptr(ffi::qd_seal_name()) };
            tracing::info!(device = ?name, "sealing 1-RTT packets sent at once on a crypto device");
        }
        // Before the endpoint has a connection, whose handshake derives the secret
        proto::crypto::rustls::keep_traffic_secrets();
        Ok(Some(Self {
            direct,
            lanes,
            started: Instant::now(),
            sealed: AtomicU64::new(0),
            swept: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        }))
    }

    fn now_us(&self) -> u64 {
        self.started.elapsed().as_micros() as u64
    }
}

#[derive(Default)]
struct Inbox {
    state: Mutex<InboxState>,
}

#[derive(Default)]
struct InboxState {
    queue: VecDeque<Datagram>,
    waker: Option<Waker>,
}

struct Datagram {
    src: SocketAddrV4,
    dst: Ipv4Addr,
    ecn: u8,
    data: Vec<u8>,
    at: Option<u64>,
}

/// A UDP socket on a [`Device`].
pub struct DpdkSocket {
    device: Arc<Device>,
    inbox: Arc<Inbox>,
    port: u16,
    /// Reports addresses as IPv4-mapped IPv6, as a dual-stack socket would.
    ipv6: bool,
    receive_turn: Option<Duration>,
    /// Holds the port reserved in the kernel.
    kernel: Option<std::net::UdpSocket>,
}

impl fmt::Debug for DpdkSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkSocket")
            .field("device", &self.device)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Drop for DpdkSocket {
    fn drop(&mut self) {
        self.device.sockets.lock().unwrap().remove(&self.port);
    }
}

impl DpdkSocket {
    fn report(&self, addr: SocketAddrV4) -> SocketAddr {
        match self.ipv6 {
            true => SocketAddrV6::new(addr.ip().to_ipv6_mapped(), addr.port(), 0, 0).into(),
            false => addr.into(),
        }
    }

    /// What a frame to `destination` starts with.
    fn header(&self, destination: SocketAddr, ecn: Option<EcnCodepoint>) -> io::Result<Header> {
        let dst = match destination {
            SocketAddr::V4(a) => a,
            SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
                Some(ip) => SocketAddrV4::new(ip, a.port()),
                // shortcut: IPv4 only; add IPv6 headers when a bench needs them.
                None => return Err(io::ErrorKind::Unsupported.into()),
            },
        };
        let device = &*self.device;
        let dst_mac = device
            .neighbors
            .read()
            .unwrap()
            .get(dst.ip())
            .copied()
            .or(device.gateway)
            .ok_or(io::ErrorKind::HostUnreachable)?;
        Ok(Header {
            dst_mac,
            src_mac: device.mac,
            src: SocketAddrV4::new(device.ip, self.port),
            dst,
            ecn: ecn.map_or(0, |e| e as u8),
        })
    }

    /// Whether [`seal`](Self::seal) takes packets that leave shared data out.
    pub(crate) fn takes_shared(&self) -> bool {
        self.device.engine.as_ref().is_some_and(|e| e.direct)
    }

    /// Whether [`seal`](Self::seal) has an engine.
    pub(crate) fn has_engine(&self) -> bool {
        self.device.engine.is_some()
    }

    /// Sends `packets` of `buf` once the engine has sealed them under `key`, without waiting
    /// for that.
    pub(crate) fn seal(
        &self,
        destination: SocketAddr,
        ecn: Option<EcnCodepoint>,
        buf: &[u8],
        shared: &Shared,
        packets: &[UnsealedPacket],
        key: &Arc<EngineKey>,
    ) -> io::Result<()> {
        let engine = self.device.engine.as_ref().expect("has_engine");
        let header = self.header(destination, ecn)?;
        let longest = match engine.direct {
            true => PIECE,
            false => STRIDE - HEADERS,
        };
        if packets.iter().any(|p| p.datagram.len() > longest) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.device.seal(engine, &header, buf, shared, packets, key);
        Ok(())
    }

    /// Waits until every packet given to [`seal`](Self::seal) under `key` is sent.
    ///
    /// shortcut: waits for as long as the engine takes, so an engine that stops hangs the
    /// connection's driver; give up after a time if one ever does.
    pub(crate) fn finish_seals(&self, key: &EngineKey) {
        let Some(engine) = &self.device.engine else {
            return;
        };
        while key.pending.load(Ordering::Acquire) > 0 {
            let queue = key.lane.load(Ordering::Relaxed);
            let mut seals = engine.lanes[queue].seals.lock().unwrap();
            let n = self.device.collect(engine, queue, &mut seals);
            engine.swept.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for DpdkSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let device = &*self.device;
        let header = self.header(transmit.destination, transmit.ecn)?;
        let segment = transmit.segment_size.unwrap_or(transmit.contents.len());
        let segments = transmit.contents.len().div_ceil(segment);
        if HEADERS + segment > STRIDE || segments > BURST {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let payloads = || transmit.contents.chunks(segment);
        let mut lens = [0u16; BURST];
        for (len, payload) in lens.iter_mut().zip(payloads()) {
            *len = (HEADERS + payload.len()) as u16;
        }
        let mut payloads = payloads();
        let offload = device.checksum_offload;
        device.transmit(&lens[..segments], offload, |frame| {
            write(frame, &header, payloads.next().unwrap(), offload);
        });
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.inbox.state.lock().unwrap();
        if state.queue.is_empty() {
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let mut n = 0;
        for (buf, meta) in bufs.iter_mut().zip(meta.iter_mut()) {
            let Some(d) = state.queue.pop_front() else {
                break;
            };
            let len = d.data.len().min(buf.len());
            buf[..len].copy_from_slice(&d.data[..len]);
            *meta = RecvMeta::default();
            meta.addr = self.report(d.src);
            meta.len = len;
            meta.stride = len;
            meta.ecn = EcnCodepoint::from_bits(d.ecn);
            meta.dst_ip = Some(match self.ipv6 {
                true => IpAddr::V6(d.dst.to_ipv6_mapped()),
                false => IpAddr::V4(d.dst),
            });
            meta.quic_trace_read_ns = d.at;
            n += 1;
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.kernel {
            Some(k) => k.local_addr(),
            None => Ok(SocketAddrV4::new(self.device.ip, self.port).into()),
        }
    }

    fn max_transmit_segments(&self) -> usize {
        BURST
    }

    fn may_fragment(&self) -> bool {
        false
    }

    fn dpdk(&self) -> Option<&DpdkSocket> {
        Some(self)
    }

    fn receive_turn(&self) -> Option<Duration> {
        self.receive_turn
    }
}

struct Header {
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src: SocketAddrV4,
    dst: SocketAddrV4,
    ecn: u8,
}

/// Writes an Ethernet, IPv4, and UDP frame carrying `payload`; returns its length.
/// With `csum_offload` the NIC computes the checksums, so the IPv4 checksum is
/// left zero and the UDP field holds the pseudo-header sum, as DPDK expects.
fn write(out: &mut [u8], h: &Header, payload: &[u8], csum_offload: bool) -> usize {
    write_headers(out, h, payload.len());
    out[HEADERS..HEADERS + payload.len()].copy_from_slice(payload);
    if !csum_offload {
        sum_in_software(&mut out[..HEADERS + payload.len()]);
    }
    HEADERS + payload.len()
}

/// Writes the headers of [`write`] for `payload_len` bytes, their checksums left to the NIC.
fn write_headers(out: &mut [u8], h: &Header, payload_len: usize) {
    out[0..6].copy_from_slice(&h.dst_mac);
    out[6..12].copy_from_slice(&h.src_mac);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut out[14..34];
    ip[0] = 0x45;
    ip[1] = h.ecn & 0b11;
    ip[2..4].copy_from_slice(&((20 + 8 + payload_len) as u16).to_be_bytes());
    ip[4..6].fill(0);
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // don't fragment
    ip[8] = 64;
    ip[9] = 17;
    ip[10..12].fill(0);
    ip[12..16].copy_from_slice(&h.src.ip().octets());
    ip[16..20].copy_from_slice(&h.dst.ip().octets());
    let udp = &mut out[34..42];
    udp[0..2].copy_from_slice(&h.src.port().to_be_bytes());
    udp[2..4].copy_from_slice(&h.dst.port().to_be_bytes());
    let udp_len = (8 + payload_len) as u16;
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    let pseudo = word_sum(&out[26..34]) + 17 + u64::from(udp_len);
    // The pseudo-header sum, folded but not complemented.
    out[40..42].copy_from_slice(&(!fold(pseudo)).to_be_bytes());
}

/// Completes the checksums of a frame that [`write`] left to the NIC.
fn sum_in_software(frame: &mut [u8]) {
    let sum = checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&sum.to_be_bytes());
    // Zero would be valid over IPv4, but Linux UDP GRO refuses such datagrams, so
    // receivers would take every segment separately.
    let udp_sum = checksum(&frame[34..]);
    // An all-zero result is sent as all ones, since zero means "no checksum".
    let udp_sum = if udp_sum == 0 { 0xffff } else { udp_sum };
    frame[40..42].copy_from_slice(&udp_sum.to_be_bytes());
}

/// The Internet checksum of `header`.
fn checksum(header: &[u8]) -> u16 {
    fold(word_sum(header))
}

/// Sums `data` as big-endian 16-bit words, padding an odd tail with a zero byte.
fn word_sum(data: &[u8]) -> u64 {
    data.chunks(2)
        .map(|w| u64::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
        .sum()
}

/// Folds a word sum to 16 bits and complements it.
fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Answers an ARP request for `ip`, so peers on the kernel stack can reach this
/// address. Returns the reply and the asker's address and MAC.
fn arp_reply(f: &[u8], mac: [u8; 6], ip: Ipv4Addr) -> Option<([u8; 60], Ipv4Addr, [u8; 6])> {
    // Ethernet/IPv4 ARP: hardware 1, protocol 0x0800, lengths 6 and 4, request 1.
    const REQUEST: [u8; 8] = [0, 1, 8, 0, 6, 4, 0, 1];
    if f.len() < 42 || f[12..14] != [8, 6] || f[14..22] != REQUEST || f[38..42] != ip.octets() {
        return None;
    }
    let asker_mac: [u8; 6] = f[22..28].try_into().unwrap();
    let asker: [u8; 4] = f[28..32].try_into().unwrap();
    // Padded to Ethernet's 60-byte minimum, which not every driver adds.
    let mut reply = [0u8; 60];
    reply[0..6].copy_from_slice(&asker_mac);
    reply[6..12].copy_from_slice(&mac);
    reply[12..14].copy_from_slice(&[8, 6]);
    reply[14..21].copy_from_slice(&REQUEST[..7]);
    reply[21] = 2; // reply
    reply[22..28].copy_from_slice(&mac);
    reply[28..32].copy_from_slice(&ip.octets());
    reply[32..38].copy_from_slice(&asker_mac);
    reply[38..42].copy_from_slice(&asker);
    Some((reply, asker.into(), asker_mac))
}

#[derive(Debug, PartialEq)]
struct Frame<'a> {
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src: SocketAddrV4,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    ecn: u8,
    payload: &'a [u8],
}

/// Parses an unfragmented IPv4 UDP frame; anything else is `None`.
fn parse(f: &[u8]) -> Option<Frame<'_>> {
    let be16 = |b: &[u8], i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
    if f.len() < HEADERS || be16(f, 12) != 0x0800 {
        return None;
    }
    let ip = &f[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let total = usize::from(be16(ip, 2));
    if ip[0] >> 4 != 4 || ihl < 20 || ip[9] != 17 || be16(ip, 6) & 0x3fff != 0 {
        return None;
    }
    if total > ip.len() || total < ihl + 8 {
        return None;
    }
    let udp = &ip[ihl..total];
    let udp_len = usize::from(be16(udp, 4));
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    let octets = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]);
    Some(Frame {
        dst_mac: f[0..6].try_into().unwrap(),
        src_mac: f[6..12].try_into().unwrap(),
        src: SocketAddrV4::new(octets(&ip[12..16]), be16(udp, 0)),
        dst_ip: octets(&ip[16..20]),
        dst_port: be16(udp, 2),
        ecn: ip[1] & 0b11,
        payload: &udp[8..udp_len],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip() {
        let header = Header {
            dst_mac: [1, 2, 3, 4, 5, 6],
            src_mac: [7, 8, 9, 10, 11, 12],
            src: "10.0.0.1:4433".parse().unwrap(),
            dst: "10.0.0.2:5000".parse().unwrap(),
            ecn: 0b10,
        };
        let mut out = [0u8; STRIDE];
        let len = write(&mut out, &header, b"hello", false);
        let frame = parse(&out[..len]).unwrap();
        assert_eq!(
            frame,
            Frame {
                dst_mac: header.dst_mac,
                src_mac: header.src_mac,
                src: header.src,
                dst_ip: *header.dst.ip(),
                dst_port: 5000,
                ecn: 0b10,
                payload: b"hello",
            }
        );
        // A valid header sums to zero once its checksum is included.
        assert_eq!(checksum(&out[14..34]), 0);
        // So does the UDP datagram with its pseudo-header, worked out here word by
        // word: addresses, protocol, UDP length, then the datagram padded to even.
        let mut words = out[26..34].to_vec();
        words.extend([0, 17, 0, 13]);
        words.extend(&out[34..len]);
        words.push(0);
        let total: u32 = words
            .chunks(2)
            .map(|w| u32::from(w[0]) << 8 | u32::from(w[1]))
            .sum();
        assert_eq!(total % 0xffff, 0, "UDP checksum does not verify");
        assert_ne!(&out[40..42], &[0, 0]);
        // Truncated and fragmented frames are rejected.
        assert!(parse(&out[..len - 1]).is_none());
        out[14 + 7] = 1;
        assert!(parse(&out[..len]).is_none());
    }

    #[test]
    fn offloaded_checksums_match_software() {
        let header = Header {
            dst_mac: [1, 2, 3, 4, 5, 6],
            src_mac: [7, 8, 9, 10, 11, 12],
            src: "10.0.0.1:4433".parse().unwrap(),
            dst: "192.168.200.7:65000".parse().unwrap(),
            ecn: 0,
        };
        for payload in [&b"hello"[..], &[0xff; 1200], &[]] {
            let mut software = [0u8; STRIDE];
            let len = write(&mut software, &header, payload, false);
            let mut nic = [0u8; STRIDE];
            assert_eq!(write(&mut nic, &header, payload, true), len);
            assert_eq!(&nic[24..26], &[0, 0], "IPv4 checksum must be left zero");
            // The NIC sums the IPv4 header, and the UDP datagram from the
            // pseudo-header sum in its checksum field, sending zero as all ones.
            let ip_sum = checksum(&nic[14..34]);
            nic[24..26].copy_from_slice(&ip_sum.to_be_bytes());
            let udp_sum = match checksum(&nic[34..len]) {
                0 => 0xffff,
                sum => sum,
            };
            nic[40..42].copy_from_slice(&udp_sum.to_be_bytes());
            assert_eq!(&nic[..len], &software[..len]);
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn headers_protected_before_sealing() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        // RFC 9001 A.3, then the same packet under AES-256 and with other packet number
        // lengths, from Python's cryptography package
        for (key, header_key, header, protected) in [
            (
                "cf3a5331653c364c88f0f379b6067e37",
                "c206b8d9b9f0f37644430b490eeaa314",
                "c1000000010008f067a5502a4262b50040750001",
                "cf000000010008f067a5502a4262b5004075c0d9",
            ),
            (
                "cf3a5331653c364c88f0f379b6067e37",
                "c206b8d9b9f0f37644430b490eeaa314",
                "408394c8f03e51570801",
                "5e8394c8f03e51570893",
            ),
            (
                "cf3a5331653c364c88f0f379b6067e37c206b8d9b9f0f37644430b490eeaa314",
                "c206b8d9b9f0f37644430b490eeaa314cf3a5331653c364c88f0f379b6067e37",
                "418394c8f03e5157080102",
                "5a8394c8f03e515708a042",
            ),
            (
                "cf3a5331653c364c88f0f379b6067e37",
                "c206b8d9b9f0f37644430b490eeaa314",
                "428394c8f03e515708010203",
                "538394c8f03e51570896e817",
            ),
            (
                "cf3a5331653c364c88f0f379b6067e37c206b8d9b9f0f37644430b490eeaa314",
                "c206b8d9b9f0f37644430b490eeaa314cf3a5331653c364c88f0f379b6067e37",
                "438394c8f03e51570801020304",
                "578394c8f03e515708fbf5788d",
            ),
        ] {
            let (key, header_key, mut header) = (hex(key), hex(header_key), hex(header));
            let (nonce, payload) = (
                hex("0ac1493ca1905853b0bba03f"),
                hex("02000000000600405a020000560303eefce7f7"),
            );
            let (len, header_len) = (key.len() as c_int, header.len() as c_int);
            unsafe {
                ffi::qd_engine_protect(
                    key.as_ptr(),
                    header_key.as_ptr(),
                    len,
                    nonce.as_ptr(),
                    payload.as_ptr(),
                    header.as_mut_ptr(),
                    header_len,
                )
            };
            assert_eq!(header, hex(protected));
        }
    }

    #[test]
    fn arp_requests_for_this_address_are_answered() {
        let mac = [2, 0, 0, 0, 0, 1];
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let mut request = [0u8; 42];
        request[0..6].fill(0xff);
        request[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        request[12..14].copy_from_slice(&[8, 6]);
        request[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        request[22..28].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        request[28..32].copy_from_slice(&[10, 0, 0, 2]);
        request[38..42].copy_from_slice(&ip.octets());

        let (reply, asker, asker_mac) = arp_reply(&request, mac, ip).unwrap();
        assert_eq!(
            (asker, asker_mac),
            (Ipv4Addr::new(10, 0, 0, 2), [2, 0, 0, 0, 0, 2])
        );
        assert_eq!(&reply[0..6], &asker_mac);
        assert_eq!(&reply[14..22], &[0, 1, 8, 0, 6, 4, 0, 2]);
        assert_eq!(&reply[22..32], &[2, 0, 0, 0, 0, 1, 10, 0, 0, 1]);
        assert_eq!(&reply[32..42], &[2, 0, 0, 0, 0, 2, 10, 0, 0, 2]);
        // A request for another address, or a reply, is left alone.
        assert!(arp_reply(&request, mac, Ipv4Addr::new(10, 0, 0, 9)).is_none());
        request[21] = 2;
        assert!(arp_reply(&request, mac, ip).is_none());
    }

    #[test]
    fn mac_parsing() {
        assert_eq!(
            parse_mac("ff:00:0a:0B:1c:2d"),
            Some([0xff, 0, 0x0a, 0x0b, 0x1c, 0x2d])
        );
        assert_eq!(parse_mac("ff:00:0a:0b:1c"), None);
        assert_eq!(parse_mac("ff:00:0a:0b:1c:2d:3e"), None);
    }
}
