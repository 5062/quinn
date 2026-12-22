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
#include <string.h>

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
    // on top of the RX ring and the bursts senders are filling.
    unsigned mbufs = (queues + 2u) * QD_RING_SIZE - 1;
    char name[RTE_MEMPOOL_NAMESIZE];
    snprintf(name, sizeof(name), "quinn_dpdk_%u", port);
    // Senders are ordinary threads that the kernel may preempt inside the pool's
    // ring. With DPDK's default handler every other thread then spins until that
    // one runs again; with this one they do not wait for it.
    pools[port] = rte_pktmbuf_pool_create_by_ops(name, mbufs, 256, 0, RTE_MBUF_DEFAULT_BUF_SIZE,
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
