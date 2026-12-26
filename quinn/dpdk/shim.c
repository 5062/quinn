// A thin C layer over the DPDK calls that are static inline in its headers, so
// the Rust socket in src/runtime/dpdk.rs can call them. Received frames are
// copied out of mbufs; frames to send are written straight into mbufs, which the
// Rust side holds only as opaque pointers.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_crypto.h>
#include <rte_cryptodev.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_eth_ring.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_ring.h>

#define QD_MAX_PORTS 32
#define QD_RING_SIZE 1024
#define QD_BURST 64
#define QD_POOL_CACHE 256
// Ring ports get this many TX queues; the rings allow several producers.
#define QD_RING_TX_QUEUES 4

static struct rte_mempool *pools[QD_MAX_PORTS];

// Returns 0 or a negative errno. DPDK pins the calling thread to its main lcore;
// the caller is an application thread, so its own CPU set is put back, and only
// the polling thread takes the main lcore (qd_pin_main_lcore).
int qd_init(int argc, char **argv) {
    cpu_set_t caller;
    int rc = pthread_getaffinity_np(pthread_self(), sizeof(caller), &caller);
    if (rc != 0) return -rc;
    if (rte_eal_init(argc, argv) < 0) {
        return -rte_errno;
    }
    rc = pthread_setaffinity_np(pthread_self(), sizeof(caller), &caller);
    return -rc;
}

// Pins the calling thread to the CPUs of DPDK's main lcore (`-l` or `--main-lcore`).
int qd_pin_main_lcore(void) {
    rte_cpuset_t cpus = rte_lcore_cpuset(rte_get_main_lcore());
    return -pthread_setaffinity_np(pthread_self(), sizeof(cpus), &cpus);
}

// Gives the calling thread an lcore ID, and with it a cache of its own in every mbuf pool.
// It then sends from the mbufs its queue last freed, which are still in the CPU's caches,
// where the shared pool hands out the one unused for longest.
//
// shortcut: IDs are never returned, and a thread past DPDK's limit (RTE_MAX_LCORE, usually
// 128) goes without a cache. Unregister threads that exit if a program sends from many.
void qd_thread_register(void) { (void)rte_thread_register(); }

#define QD_TX_CKSUM (RTE_ETH_TX_OFFLOAD_IPV4_CKSUM | RTE_ETH_TX_OFFLOAD_UDP_CKSUM)

// Configures one RX queue and up to `*tx_queues` TX queues on `port` (fewer if
// the driver has fewer), starts it, and writes back the TX queue count and MAC.
// Requests IPv4 and UDP checksum offload when the driver offers both, and writes
// whether it did to `*csum_offload`.
int qd_port_start(uint16_t port, uint16_t *tx_queues, uint8_t mac_out[6],
                  uint8_t *csum_offload) {
    if (port >= QD_MAX_PORTS || !rte_eth_dev_is_valid_port(port)) {
        return -ENODEV;
    }
    struct rte_eth_dev_info info;
    int rc = rte_eth_dev_info_get(port, &info);
    if (rc < 0) return rc;
    uint16_t queues = *tx_queues;
    if (queues > info.max_tx_queues) queues = info.max_tx_queues;
    if (queues == 0) queues = 1;
    // A driver may hold a ring of sent mbufs per TX queue until it reclaims them,
    // on top of the RX ring and the bursts senders are filling. A sender's cache holds up to
    // half as much again as its size.
    unsigned mbufs = (queues + 2u) * QD_RING_SIZE + queues * QD_POOL_CACHE * 3 / 2 - 1;
    char name[RTE_MEMPOOL_NAMESIZE];
    snprintf(name, sizeof(name), "quinn_dpdk_%u", port);
    // Senders are ordinary threads that the kernel may preempt inside the pool's
    // ring. With DPDK's default handler every other thread then spins until that
    // one runs again; with this one they do not wait for it.
    pools[port] = rte_pktmbuf_pool_create_by_ops(name, mbufs, QD_POOL_CACHE, 0, RTE_MBUF_DEFAULT_BUF_SIZE,
                                                 rte_eth_dev_socket_id(port), "ring_mt_rts");
    if (pools[port] == NULL) {
        return -rte_errno;
    }
    struct rte_eth_conf conf;
    memset(&conf, 0, sizeof(conf));
    if ((info.tx_offload_capa & QD_TX_CKSUM) == QD_TX_CKSUM) conf.txmode.offloads = QD_TX_CKSUM;
    *csum_offload = conf.txmode.offloads != 0;
    rc = rte_eth_dev_configure(port, 1, queues, &conf);
    if (rc < 0) return rc;
    int socket = rte_eth_dev_socket_id(port);
    rc = rte_eth_rx_queue_setup(port, 0, QD_RING_SIZE, socket, NULL, pools[port]);
    if (rc < 0) return rc;
    for (uint16_t q = 0; q < queues; q++) {
        rc = rte_eth_tx_queue_setup(port, q, QD_RING_SIZE, socket, NULL);
        if (rc < 0) return rc;
    }
    *tx_queues = queues;
    rc = rte_eth_dev_start(port);
    if (rc < 0) return rc;
    // Not every driver supports it; the socket filters by MAC itself.
    (void)rte_eth_promiscuous_enable(port);
    struct rte_ether_addr addr;
    rc = rte_eth_macaddr_get(port, &addr);
    if (rc < 0) return rc;
    memcpy(mac_out, addr.addr_bytes, 6);
    return 0;
}

// Creates two ring ports wired back to back, for tests without a NIC. A port's
// TX queues all feed the one ring its peer receives from.
int qd_ring_pair(uint16_t *a, uint16_t *b) {
    static unsigned pair_count;
    char name[RTE_RING_NAMESIZE];
    unsigned n = pair_count++;
    snprintf(name, sizeof(name), "qd_ab_%u", n);
    struct rte_ring *ab = rte_ring_create(name, QD_RING_SIZE, SOCKET_ID_ANY, 0);
    snprintf(name, sizeof(name), "qd_ba_%u", n);
    struct rte_ring *ba = rte_ring_create(name, QD_RING_SIZE, SOCKET_ID_ANY, 0);
    if (ab == NULL || ba == NULL) {
        return -rte_errno;
    }
    snprintf(name, sizeof(name), "qd_a_%u", n);
    struct rte_ring *to_b[QD_RING_TX_QUEUES], *to_a[QD_RING_TX_QUEUES];
    for (int q = 0; q < QD_RING_TX_QUEUES; q++) {
        to_b[q] = ab;
        to_a[q] = ba;
    }
    int pa = rte_eth_from_rings(name, &ba, 1, to_b, QD_RING_TX_QUEUES, SOCKET_ID_ANY);
    snprintf(name, sizeof(name), "qd_b_%u", n);
    int pb = rte_eth_from_rings(name, &ab, 1, to_a, QD_RING_TX_QUEUES, SOCKET_ID_ANY);
    if (pa < 0 || pb < 0) {
        return -rte_errno;
    }
    *a = (uint16_t)pa;
    *b = (uint16_t)pb;
    return 0;
}

// Receives up to `max` frames into `buf` at `stride`-byte slots, writing each
// frame's length to `lens`. A frame longer than `stride` is truncated, and a
// chained mbuf contributes only its first segment. Returns the frame count.
uint16_t qd_rx(uint16_t port, uint8_t *buf, uint16_t stride, uint16_t *lens, uint16_t max) {
    struct rte_mbuf *mbufs[QD_BURST];
    if (max > QD_BURST) max = QD_BURST;
    uint16_t n = rte_eth_rx_burst(port, 0, mbufs, max);
    for (uint16_t i = 0; i < n; i++) {
        uint16_t len = rte_pktmbuf_data_len(mbufs[i]);
        if (len > stride) len = stride;
        memcpy(buf + (size_t)i * stride, rte_pktmbuf_mtod(mbufs[i], void *), len);
        lens[i] = len;
        rte_pktmbuf_free(mbufs[i]);
    }
    return n;
}

// Allocates `n` mbufs of `lens[i]` bytes for the caller to fill, writing each
// mbuf to `mbufs` and its data to `data`. With `csum_offload`, each mbuf asks the
// NIC for its IPv4 and UDP checksums, so the caller must fill an IPv4 UDP frame
// with a zero IPv4 checksum and the pseudo-header sum in the UDP checksum field.
// Returns 0, or a negative errno with nothing allocated (-ENOBUFS when the pool
// is short).
int qd_tx_alloc(uint16_t port, const uint16_t *lens, uint16_t n, int csum_offload,
                struct rte_mbuf **mbufs, uint8_t **data) {
    if (n > QD_BURST) return -EINVAL;
    if (n == 0) return 0;
    if (rte_pktmbuf_alloc_bulk(pools[port], mbufs, n) != 0) return -ENOBUFS;
    for (uint16_t i = 0; i < n; i++) {
        data[i] = (uint8_t *)rte_pktmbuf_append(mbufs[i], lens[i]);
        if (data[i] == NULL) {
            rte_pktmbuf_free_bulk(mbufs, n);
            return -EMSGSIZE;
        }
        if (csum_offload) {
            mbufs[i]->ol_flags |=
                RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_UDP_CKSUM;
            mbufs[i]->l2_len = sizeof(struct rte_ether_hdr);
            mbufs[i]->l3_len = sizeof(struct rte_ipv4_hdr);
        }
    }
    return 0;
}

// Writes the drops the NIC counts on `port` since it started: frames missed
// because the RX ring was full, RX mbuf allocation failures, and TX errors.
int qd_port_drops(uint16_t port, uint64_t out[3]) {
    struct rte_eth_stats stats;
    int rc = rte_eth_stats_get(port, &stats);
    if (rc < 0) return rc;
    out[0] = stats.imissed;
    out[1] = stats.rx_nombuf;
    out[2] = stats.oerrors;
    return 0;
}

// Sends `n` mbufs from qd_tx_alloc on TX queue `queue`. Returns how many the
// driver accepted; the rest are freed, as a full NIC queue drops them.
// Callers serialize calls per queue: a DPDK TX queue is not thread safe.
uint16_t qd_tx_send(uint16_t port, uint16_t queue, struct rte_mbuf **mbufs, uint16_t n) {
    uint16_t sent = rte_eth_tx_burst(port, queue, mbufs, n);
    if (sent < n) rte_pktmbuf_free_bulk(mbufs + sent, n - sent);
    return sent;
}

// Sealing 1-RTT packets on a crypto device, in place in the mbufs they are sent from.
//
// Each transmit queue has a queue pair, and its caller holds that queue's lock. The mlx5
// driver skips its gather step because header, payload and tag lie next to each other.

#define QD_SEAL_DEPTH 256
#define QD_SESSIONS 16384
#define QD_NONCE 12
#define QD_TAG 16
#define QD_IV_OFFSET (sizeof(struct rte_crypto_op) + sizeof(struct rte_crypto_sym_op))

struct qd_seal {
    void *session;
    struct rte_mbuf *mbuf;
    uint32_t header_offset; // of the QUIC header in the frame
    uint32_t header_len;
    uint32_t payload_len; // without the tag, which the frame has room for
    uint8_t nonce[QD_NONCE];
};

// A queue pair's idle ops, so that posting never touches a pool the threads share.
struct qd_idle {
    uint32_t n;
    struct rte_crypto_op *ops[QD_SEAL_DEPTH];
};

static struct rte_mempool *seal_sessions;
static struct qd_idle *seal_idle;
static uint8_t seal_dev;
static pthread_mutex_t seal_session_lock = PTHREAD_MUTEX_INITIALIZER;

// Starts the first crypto device with `queues` queue pairs. Returns 0, -ENODEV if DPDK has
// no crypto device, -EBUSY if it is started already, or another negative errno.
int qd_seal_open(uint16_t queues) {
    if (rte_cryptodev_count() == 0) return -ENODEV;
    if (seal_sessions != NULL) return -EBUSY;
    uint8_t dev = 0;
    while (!rte_cryptodev_is_valid_dev(dev)) dev++;
    int socket = rte_cryptodev_socket_id(dev);
    struct rte_cryptodev_config config = {.socket_id = socket, .nb_queue_pairs = queues};
    int rc = rte_cryptodev_configure(dev, &config);
    if (rc < 0) return rc;
    struct rte_mempool *ops = rte_crypto_op_pool_create(
        "quinn_seal_ops", RTE_CRYPTO_OP_TYPE_SYMMETRIC, queues * QD_SEAL_DEPTH, 0, 16, socket);
    seal_idle = calloc(queues, sizeof(*seal_idle));
    struct rte_mempool *sessions = rte_cryptodev_sym_session_pool_create(
        "quinn_seal_sessions", QD_SESSIONS, rte_cryptodev_sym_get_private_session_size(dev), 0, 0,
        socket);
    if (seal_idle == NULL) return -ENOMEM;
    if (ops == NULL || sessions == NULL) return -rte_errno;
    // Twice the most one dequeue takes, at least: when a dequeue empties a queue that was
    // full, the mlx5 driver (DPDK 26.03) counts the ops but returns no pointers.
    struct rte_cryptodev_qp_conf qp = {.nb_descriptors = QD_SEAL_DEPTH, .mp_session = sessions};
    for (uint16_t q = 0; q < queues; q++) {
        rc = rte_cryptodev_queue_pair_setup(dev, q, &qp, socket);
        if (rc < 0) return rc;
        struct qd_idle *idle = &seal_idle[q];
        idle->n = rte_crypto_op_bulk_alloc(ops, RTE_CRYPTO_OP_TYPE_SYMMETRIC, idle->ops,
                                           QD_SEAL_DEPTH);
        if (idle->n != QD_SEAL_DEPTH) return -ENOMEM;
    }
    rc = rte_cryptodev_start(dev);
    if (rc < 0) return rc;
    seal_dev = dev;
    seal_sessions = sessions;
    return 0;
}

const char *qd_seal_name(void) { return rte_cryptodev_name_get(seal_dev); }

// Creates a session sealing under an AES-GCM key with headers of `header_len` bytes, which
// a session fixes. Returns NULL if the device or its session pool refuses.
void *qd_seal_session(const uint8_t *key, uint16_t key_len, uint16_t header_len) {
    struct rte_crypto_sym_xform aead = {
        .type = RTE_CRYPTO_SYM_XFORM_AEAD,
        .aead = {.op = RTE_CRYPTO_AEAD_OP_ENCRYPT,
                 .algo = RTE_CRYPTO_AEAD_AES_GCM,
                 .key = {.data = key, .length = key_len},
                 .iv = {.offset = QD_IV_OFFSET, .length = QD_NONCE},
                 .digest_length = QD_TAG,
                 .aad_length = header_len},
    };
    pthread_mutex_lock(&seal_session_lock);
    void *session = rte_cryptodev_sym_session_create(seal_dev, &aead, seal_sessions);
    pthread_mutex_unlock(&seal_session_lock);
    return session;
}

void qd_seal_session_free(void *session) {
    pthread_mutex_lock(&seal_session_lock);
    rte_cryptodev_sym_session_free(seal_dev, session);
    pthread_mutex_unlock(&seal_session_lock);
}

// Writes a frame out of this core's caches and drops it from them. A BlueField-3's engine
// overwriting lines that a core still held slowed the threads on other cores too, by a tenth.
static void evict(const void *frame, uint32_t len) {
#ifdef __aarch64__
    // DPDK's RTE_CACHE_LINE_SIZE is 128 on Arm, where these cores have lines of 64
    for (uintptr_t line = (uintptr_t)frame & ~(uintptr_t)63; line < (uintptr_t)frame + len; line += 64)
        __asm__ volatile("dc civac, %0" : : "r"(line) : "memory");
#else
    (void)frame, (void)len;
#endif
}

// Posts up to QD_BURST seals on queue pair `queue`. Returns how many it took.
uint16_t qd_seal_post(uint16_t queue, const struct qd_seal *seals, uint16_t n) {
    struct qd_idle *idle = &seal_idle[queue];
    if (n > QD_BURST || n > idle->n) return 0;
    struct rte_crypto_op **ops = &idle->ops[idle->n - n];
    for (uint16_t i = 0; i < n; i++) {
        const struct qd_seal *s = &seals[i];
        struct rte_crypto_sym_op *sym = ops[i]->sym;
        uint32_t payload = s->header_offset + s->header_len, tag = payload + s->payload_len;
        ops[i]->status = RTE_CRYPTO_OP_STATUS_NOT_PROCESSED;
        rte_crypto_op_attach_sym_session(ops[i], s->session);
        memcpy(rte_crypto_op_ctod_offset(ops[i], uint8_t *, QD_IV_OFFSET), s->nonce, QD_NONCE);
        sym->m_src = s->mbuf;
        sym->m_dst = NULL;
        sym->aead.data.offset = payload;
        sym->aead.data.length = s->payload_len;
        sym->aead.aad.data = rte_pktmbuf_mtod_offset(s->mbuf, uint8_t *, s->header_offset);
        sym->aead.aad.phys_addr = rte_pktmbuf_iova_offset(s->mbuf, s->header_offset);
        sym->aead.digest.data = rte_pktmbuf_mtod_offset(s->mbuf, uint8_t *, tag);
        sym->aead.digest.phys_addr = rte_pktmbuf_iova_offset(s->mbuf, tag);
        evict(rte_pktmbuf_mtod(s->mbuf, void *), tag + QD_TAG);
    }
    uint16_t taken = rte_cryptodev_enqueue_burst(seal_dev, queue, ops, n);
    // The ops not taken stay idle
    memmove(ops, ops + taken, (n - taken) * sizeof(*ops));
    idle->n -= taken;
    return taken;
}

// Takes up to QD_BURST finished seals from queue pair `queue`, in the order posted, writing
// each one's mbuf and whether it was sealed.
uint16_t qd_seal_collect(uint16_t queue, struct rte_mbuf **mbufs, uint8_t *sealed) {
    struct rte_crypto_op *ops[QD_BURST];
    uint16_t n = rte_cryptodev_dequeue_burst(seal_dev, queue, ops, QD_BURST);
    for (uint16_t i = 0; i < n; i++) {
        mbufs[i] = ops[i]->sym->m_src;
        sealed[i] = ops[i]->status == RTE_CRYPTO_OP_STATUS_SUCCESS;
    }
    struct qd_idle *idle = &seal_idle[queue];
    memcpy(&idle->ops[idle->n], ops, n * sizeof(*ops));
    idle->n += n;
    return n;
}

void qd_tx_free(struct rte_mbuf **mbufs, uint16_t n) { rte_pktmbuf_free_bulk(mbufs, n); }
