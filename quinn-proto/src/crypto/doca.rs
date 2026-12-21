//! Seals 1-RTT packets on the BlueField-3 AES-GCM engine through DOCA (`doca/shim.c`).
//!
//! Built only with `QUINN_BUILD_DOCA=1`, and used only when `QUINN_DOCA=1` at launch.
//! Then a constructor installs [`provider`] as rustls's process-wide default, so a TLS
//! configuration built without an explicit provider wraps aws-lc's AES-GCM suites.
//! Their QUIC packet keys keep sealing on the CPU one packet at a time, and also record
//! the raw key so that [`seal`] can seal a whole transmit on the engine, in place in the
//! connection's send buffer, which the engine reads once it is registered.
//!
//! One lock covers the engine: one DOCA context serves every thread.
// shortcut: one engine context behind one lock serializes the workers' seals; give each
// worker its own context if the lock shows in a profile.

use std::{
    collections::HashMap,
    ffi::{CString, c_char, c_int, c_void},
    ops::Range,
    ptr,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rustls::{
    CipherSuite, CipherSuiteCommon, Error, SupportedCipherSuite, Tls13CipherSuite,
    crypto::{
        CryptoProvider,
        cipher::{AeadKey, Iv},
    },
    quic,
};

const TAG: usize = 16;
const NONCE: usize = 12;

#[repr(C)]
struct Packet {
    start: *mut u8,
    header_len: u32,
    payload_len: u32,
    nonce: [u8; NONCE],
}

unsafe extern "C" {
    fn qd_doca_init(lib_dir: *const c_char) -> c_int;
    fn qd_doca_key(raw: *const u8, len: usize) -> *mut c_void;
    fn qd_doca_key_free(key: *mut c_void);
    fn qd_doca_register(addr: *mut c_void, len: usize) -> *mut c_void;
    fn qd_doca_unregister(mmap: *mut c_void);
    fn qd_doca_seal(mmap: *mut c_void, key: *mut c_void, packets: *const Packet, n: u32) -> c_int;
}

/// Set once the provider is installed, and cleared if the engine fails to start.
static ENABLED: AtomicBool = AtomicBool::new(false);
static ENGINE: Mutex<Engine> = Mutex::new(Engine {
    started: None,
    keys: None,
    buffers: None,
    packets: Vec::new(),
    stats: [0; 15],
});

struct Engine {
    started: Option<bool>,
    /// Keys by the address of the [`Key`] rustls handed to Quinn
    keys: Option<HashMap<usize, Entry>>,
    /// Registered send buffers by start address, with their length and registration
    buffers: Option<HashMap<usize, (usize, *mut c_void)>>,
    packets: Vec<Packet>,
    stats: [u64; 15],
}

// The raw pointers are DOCA handles, used only under the lock.
unsafe impl Send for Engine {}

struct Entry {
    raw: [u8; 32],
    raw_len: usize,
    iv: [u8; NONCE],
    /// The key on the engine, created on its first seal
    engine: *mut c_void,
}

#[used]
#[link_section = ".init_array"]
static INSTALL: extern "C" fn() = install;

extern "C" fn install() {
    if std::env::var_os("QUINN_DOCA").is_none_or(|v| v != "1") {
        return;
    }
    let provider = provider(rustls::crypto::aws_lc_rs::default_provider());
    match provider.install_default() {
        Ok(()) => {
            ENABLED.store(true, Ordering::Relaxed);
            eprintln!("quinn doca: sealing 1-RTT AES-GCM packets on the engine");
        }
        Err(_) => eprintln!("quinn doca: a crypto provider was already installed; not sealing"),
    }
}

/// `base` with its AES-GCM TLS 1.3 suites' QUIC keys recording their raw key for [`seal`]
pub fn provider(mut base: CryptoProvider) -> CryptoProvider {
    for suite in &mut base.cipher_suites {
        // Refutable only when rustls is built with TLS 1.2.
        #[allow(irrefutable_let_patterns)]
        let SupportedCipherSuite::Tls13(s) = *suite else {
            continue;
        };
        let (
            Some(quic),
            CipherSuite::TLS13_AES_128_GCM_SHA256 | CipherSuite::TLS13_AES_256_GCM_SHA384,
        ) = (s.quic, s.common.suite)
        else {
            continue;
        };
        // Suites are 'static in rustls; this runs once per process.
        *suite = SupportedCipherSuite::Tls13(Box::leak(Box::new(Tls13CipherSuite {
            common: CipherSuiteCommon {
                suite: s.common.suite,
                hash_provider: s.common.hash_provider,
                confidentiality_limit: s.common.confidentiality_limit,
            },
            hkdf_provider: s.hkdf_provider,
            aead_alg: s.aead_alg,
            quic: Some(Box::leak(Box::new(Algorithm(quic)))),
        })));
    }
    base
}

/// Whether 1-RTT packets should be held and sealed per transmit
pub(crate) fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Seals `packets` of `buf` in place on the engine under `key`, as
/// [`crate::crypto::PacketKey::encrypt_batch`] describes them. Returns false, with
/// `buf` untouched, when the engine cannot take them, so the caller seals them itself.
pub(crate) fn seal(
    key: &dyn quic::PacketKey,
    buf: &mut Vec<u8>,
    packets: &[(u64, Range<usize>, usize)],
) -> bool {
    let wait = std::time::Instant::now();
    let mut engine = ENGINE.lock().unwrap();
    let waited = wait.elapsed();
    let engine = &mut *engine;
    if !*engine.started.get_or_insert_with(start) {
        ENABLED.store(false, Ordering::Relaxed);
        return false;
    }
    let addr = key as *const dyn quic::PacketKey as *const () as usize;
    let Some(entry) = engine.keys.get_or_insert_with(HashMap::new).get_mut(&addr) else {
        return fallback("a 1-RTT key the provider did not make");
    };
    if entry.engine.is_null() {
        entry.engine = unsafe { qd_doca_key(entry.raw.as_ptr(), entry.raw_len) };
        if entry.engine.is_null() {
            return fallback("the engine refused a key");
        }
        entry.raw = [0; 32];
    }
    let Some(mmap) = registration(engine.buffers.get_or_insert_with(HashMap::new), buf) else {
        return fallback("the engine could not register a send buffer");
    };
    engine.packets.clear();
    for (number, span, header_len) in packets {
        let mut nonce = entry.iv;
        for (n, pn) in nonce[NONCE - 8..].iter_mut().zip(number.to_be_bytes()) {
            *n ^= pn;
        }
        engine.packets.push(Packet {
            start: buf[span.start..].as_mut_ptr(),
            header_len: *header_len as u32,
            payload_len: (span.len() - header_len - TAG) as u32,
            nonce,
        });
    }
    let sealing = std::time::Instant::now();
    let sealed = unsafe {
        qd_doca_seal(
            mmap,
            entry.engine,
            engine.packets.as_ptr(),
            engine.packets.len() as u32,
        )
    };
    // Some packets may now hold ciphertext and others plaintext, and the plaintext is
    // gone, so there is nothing safe left to send.
    assert_eq!(
        sealed, 0,
        "quinn doca: the engine failed to seal a transmit"
    );
    // shortcut: prototype diagnostics, printed every 2^16 transmits; remove once measured.
    let stats = &mut engine.stats;
    stats[0] += 1;
    stats[1] += packets.len() as u64;
    stats[2] += sealing.elapsed().as_nanos() as u64;
    stats[3] += waited.as_nanos() as u64;
    stats[4 + packets.len().min(10)] += 1;
    if stats[0] % 65536 == 0 {
        eprintln!(
            "quinn doca: {} transmits, {:.2} packets each, {:.0} ns sealing per packet, {:.0} ns lock wait per transmit, by size 0..=10 {:?}",
            stats[0],
            stats[1] as f64 / stats[0] as f64,
            stats[2] as f64 / stats[1] as f64,
            stats[3] as f64 / stats[0] as f64,
            &stats[4..15],
        );
    }
    if !SEALED.swap(true, Ordering::Relaxed) {
        eprintln!(
            "quinn doca: the engine sealed its first transmit, of {} packets",
            packets.len()
        );
    }
    true
}

static SEALED: AtomicBool = AtomicBool::new(false);
static FELL_BACK: AtomicBool = AtomicBool::new(false);

/// Says, the first time only, why a transmit is sealed on the CPU instead
fn fallback(reason: &str) -> bool {
    if !FELL_BACK.swap(true, Ordering::Relaxed) {
        eprintln!("quinn doca: sealing a transmit on the CPU: {reason}; later ones are not logged");
    }
    false
}

/// The engine's registration of `buf`'s allocation, made on its first seal
fn registration(
    buffers: &mut HashMap<usize, (usize, *mut c_void)>,
    buf: &mut Vec<u8>,
) -> Option<*mut c_void> {
    let (addr, len) = (buf.as_mut_ptr() as usize, buf.capacity());
    match buffers.get(&addr) {
        Some(&(registered, mmap)) if registered == len => return Some(mmap),
        // shortcut: a send buffer that grew was reallocated, and its old allocation was
        // freed while still registered. The connection reserves enough up front that
        // this should not happen; forget the stale registration if it does.
        Some(&(_, mmap)) => unsafe { qd_doca_unregister(mmap) },
        None => {}
    }
    let mmap = unsafe { qd_doca_register(buf.as_mut_ptr().cast(), len) };
    if mmap.is_null() {
        buffers.remove(&addr);
        return None;
    }
    buffers.insert(addr, (len, mmap));
    Some(mmap)
}

/// Drops the engine's registration of the send buffer at `addr`, before it is freed
pub fn forget_buffer(addr: *const u8) {
    let mut engine = ENGINE.lock().unwrap();
    if let Some((_, mmap)) = engine
        .buffers
        .as_mut()
        .and_then(|b| b.remove(&(addr as usize)))
    {
        unsafe { qd_doca_unregister(mmap) };
    }
}

/// Opens the engine, then checks one sealed packet against aws-lc byte for byte
fn start() -> bool {
    let dir = CString::new(env!("QUINN_DOCA_LIB_DIR")).unwrap();
    if unsafe { qd_doca_init(dir.as_ptr()) } != 0 {
        eprintln!("quinn doca: the engine did not start; sealing on the CPU");
        return false;
    }
    let raw = [7u8; 32];
    let iv = [9u8; NONCE];
    let (header_len, payload_len) = (25, 1175);
    let mut packet: Vec<u8> = Vec::with_capacity(header_len + payload_len + TAG);
    packet.extend((0..header_len + payload_len).map(|i| i as u8));
    let mut expected = packet.clone();
    let cpu = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &raw).unwrap());
    let (header, payload) = expected.split_at_mut(header_len);
    let tag = cpu
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(iv),
            Aad::from(&*header),
            payload,
        )
        .unwrap();
    expected.extend_from_slice(tag.as_ref());

    packet.resize(header_len + payload_len + TAG, 0);
    let ok = unsafe {
        let key = qd_doca_key(raw.as_ptr(), raw.len());
        let mmap = qd_doca_register(packet.as_mut_ptr().cast(), packet.capacity());
        let sealed = !key.is_null()
            && !mmap.is_null()
            && qd_doca_seal(
                mmap,
                key,
                &Packet {
                    start: packet.as_mut_ptr(),
                    header_len: header_len as u32,
                    payload_len: payload_len as u32,
                    nonce: iv,
                },
                1,
            ) == 0;
        if !mmap.is_null() {
            qd_doca_unregister(mmap);
        }
        if !key.is_null() {
            qd_doca_key_free(key);
        }
        sealed
    };
    if !ok || packet != expected {
        eprintln!("quinn doca: the engine's packet does not match aws-lc; sealing on the CPU");
        return false;
    }
    true
}

/// A suite's QUIC algorithm whose packet keys record their raw key for the engine
struct Algorithm(&'static dyn quic::Algorithm);

impl quic::Algorithm for Algorithm {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        let mut raw = [0; 32];
        let raw_len = key.as_ref().len();
        raw[..raw_len].copy_from_slice(key.as_ref());
        let mut nonce = [0; NONCE];
        nonce.copy_from_slice(iv.as_ref());
        let key = Box::new(Key(self.0.packet_key(key, iv)));
        let addr = &*key as *const Key as usize;
        ENGINE
            .lock()
            .unwrap()
            .keys
            .get_or_insert_with(HashMap::new)
            .insert(
                addr,
                Entry {
                    raw,
                    raw_len,
                    iv: nonce,
                    engine: ptr::null_mut(),
                },
            );
        key
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        self.0.header_protection_key(key)
    }

    fn aead_key_len(&self) -> usize {
        self.0.aead_key_len()
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }
}

/// aws-lc's packet key, registered with the engine for as long as it lives
struct Key(Box<dyn quic::PacketKey>);

impl Drop for Key {
    fn drop(&mut self) {
        let mut engine = ENGINE.lock().unwrap();
        let addr = self as *const Self as usize;
        if let Some(entry) = engine.keys.as_mut().and_then(|k| k.remove(&addr)) {
            if !entry.engine.is_null() {
                unsafe { qd_doca_key_free(entry.engine) };
            }
        }
    }
}

impl quic::PacketKey for Key {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        self.0.encrypt_in_place(packet_number, header, payload)
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.0.decrypt_in_place(packet_number, header, payload)
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}
