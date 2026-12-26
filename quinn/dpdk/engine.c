// Sealing on a BlueField-3's AES-GCM engine and sending what it sealed, from this file's own
// queues instead of DPDK's crypto and transmit ones, for packets whose data many connections
// get. A packet's slot holds what is its own: its header and the first bytes of its payload,
// and its headers for the wire. The rest of its payload is in a piece, which packets of other
// connections share. The engine joins the two, and the NIC joins the finished headers and the
// ciphertext, so no core copies the data for each connection or touches a packet once sealed.
//
// The headers can be finished first because AES-GCM encrypts in counter mode: the ciphertext
// that header protection samples follows from the key, the packet number and 19 bytes of
// plaintext or fewer.
//
// Each lane has a queue pair for the engine, a raw Ethernet one, and their completion queues,
// and its caller holds the lane's lock.
//
// DPDK reaches the engine only through its crypto device, which completes operations one by
// one and cannot send. The command layouts are from its drivers/common/mlx5/mlx5_prm.h.
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#ifdef __aarch64__
#include <arm_neon.h>
#endif
#include <infiniband/mlx5dv.h>
#include <infiniband/verbs.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_dev.h>
#include <rte_ethdev.h>
#include <rte_io.h>
#include <rte_malloc.h>

#define LOG_DEPTH 8
#define DEPTH (1 << LOG_DEPTH) // packets a lane has in flight, matching SEAL_DEPTH in dpdk.rs
#define TAG 16
#define FRAME_HEADERS 42 // Ethernet, IPv4 and UDP

// These match dpdk.rs. A lane has PIECES pieces and, for each, COPIES slots joined to it.
#define PIECES 256
#define COPIES 4
#define SLOTS (PIECES * COPIES)
#define PIECE 1536
// A slot's parts. The caller writes WIRE and HEAD, and the engine only DST: it is slow, for
// every core, to have it overwrite lines a core still holds.
#define SLOT 2048
#define SIDE 0      // the engine's side record: IV and sizes, which it overwrites with a status
#define WIRE 64     // Ethernet, IPv4, UDP, and the header, protected
#define HEAD_END 320 // where the header, unprotected, and the start of the payload end
#define HEAD 128    // the most bytes of those
#define DST 512     // the engine's output: the header again, the ciphertext and the tag

struct seal_wqe { // mlx5_gga_wqe in DPDK
    uint32_t opcode, sq_ds, flags, ctrl1, ctrl2, side_lkey;
    uint64_t side_addr;
    struct {
        uint32_t bytes, lkey;
        uint64_t addr;
    } src, dst;
};

struct send_wqe { // control, Ethernet and two data segments
    uint32_t opcode, sq_ds, flags, rsvd0;
    uint32_t rsvd1, checksums, rsvd2, inline_header;
    struct {
        uint32_t bytes, lkey;
        uint64_t addr;
    } seg[2];
};
_Static_assert(sizeof(struct seal_wqe) == 64 && sizeof(struct send_wqe) == 64, "one entry each");

struct cq {
    const volatile uint8_t *entries;
    volatile uint32_t *doorbell;
    uint32_t n, taken;
};

struct lane {
    struct seal_wqe *seals;
    struct send_wqe *sends;
    volatile uint32_t *seal_doorbell, *send_doorbell;
    volatile uint64_t *seal_bell, *send_bell;
    struct cq seal_cq, send_cq;
    uint32_t seal_qpn, send_qpn, n_sends;
    uint64_t posted, sent, done; // packets given to the engine, to the wire, and off it
    struct {
        uint16_t slot, header, plain;
    } posts[DEPTH]; // what each packet in flight is
} __attribute__((aligned(128)));

static struct ibv_context *ctx;
static struct ibv_pd *pd;
static uint32_t pdn, slots_lkey;
static uint8_t *slots, *pieces;
static uint32_t *joined; // for each slot, a memory key that has its HEAD, then its piece
static struct lane *lanes;

struct key {
    struct mlx5dv_devx_obj *object;
    uint32_t id; // what requests name it by, big-endian
    int rounds;
    uint8_t seal[240], header[240]; // round keys
};

// Says which step of opening the engine failed, and returns `rc`, or -EIO if that is 0
static int fail(const char *step, int rc) {
    fprintf(stderr, "quinn engine: %s failed: %s\n", step, strerror(-rc));
    return rc ? rc : -EIO;
}

// Command fields by the bit they start at and their width, most significant bit first
static void set(uint8_t *cmd, unsigned bit, unsigned width, uint64_t value) {
    for (unsigned i = 0; i < width; i++) {
        unsigned at = bit + width - 1 - i;
        uint8_t mask = 0x80 >> at % 8;
        cmd[at / 8] = value >> i & 1 ? cmd[at / 8] | mask : cmd[at / 8] & ~mask;
    }
}

static uint32_t be24(const uint8_t *p) { return p[0] << 16 | p[1] << 8 | p[2]; }

static int cq_open(struct cq *q, struct ibv_cq **cq, uint32_t *cqn) {
    // On Arm the library may choose entries of 128 bytes
    struct ibv_cq_init_attr_ex attr = {.cqe = DEPTH, .wc_flags = IBV_WC_STANDARD_FLAGS};
    struct mlx5dv_cq_init_attr size = {.comp_mask = MLX5DV_CQ_INIT_ATTR_MASK_CQE_SIZE, .cqe_size = 64};
    struct ibv_cq_ex *made = mlx5dv_create_cq(ctx, &attr, &size);
    if (made == NULL) return fail("creating a completion queue", -errno);
    struct mlx5dv_cq dv = {0};
    struct mlx5dv_obj obj = {.cq = {.in = *cq = ibv_cq_ex_to_cq(made), .out = &dv}};
    if (mlx5dv_init_obj(&obj, MLX5DV_OBJ_CQ) || dv.cqe_size != 64)
        return fail("getting a completion queue of 64-byte entries", -ENOTSUP);
    *q = (struct cq){.entries = dv.buf, .doorbell = (void *)dv.dbrec, .n = dv.cqe_cnt};
    *cqn = dv.cqn;
    return 0;
}

// Creates the lane's queue pair for the engine, which needs the `mmo` bit that verbs cannot
// set, with its ring in this host's memory, and connects it to itself.
static int seal_queue_open(struct lane *l) {
    enum { RING = sizeof(struct seal_wqe) * DEPTH, QPC = 0xc0, INIT = 0x502, RTR = 0x503, RTS = 0x504 };
    uint8_t in[464] = {0}, out[16] = {0};
    struct ibv_cq *cq;
    uint32_t cqn;
    void *mem;
    int rc = cq_open(&l->seal_cq, &cq, &cqn);
    if (rc < 0) return rc;
    if (posix_memalign(&mem, 4096, RING + 4096) != 0) return -ENOMEM;
    memset(mem, 0, RING + 4096);
    struct mlx5dv_devx_umem *umem = mlx5dv_devx_umem_reg(ctx, mem, RING + 4096, IBV_ACCESS_LOCAL_WRITE);
    if (umem == NULL) return fail("registering a ring", -errno);
    struct mlx5dv_devx_uar *uar = mlx5dv_devx_alloc_uar(ctx, MLX5DV_UAR_ALLOC_TYPE_NC);
    if (uar == NULL) return fail("getting a doorbell page", -errno);

    set(in, 0, 16, 0x500);           // CREATE_QP
    set(in, 0x40, 1, 1);             // qpc_ext
    set(in, 0x882, 1, 1);            // qpc_extension.mmo
    set(in, 0x840, 32, umem->umem_id); // wq_umem_id, at offset 0
    set(in, 0x860, 1, 1);            // wq_umem_valid
    set(in, QPC + 0x28, 24, pdn);
    set(in, QPC + 0x51, 4, LOG_DEPTH); // log_sq_size
    set(in, QPC + 0x68, 24, uar->page_id);
    set(in, QPC + 0x3e8, 24, cqn);     // cqn_snd
    set(in, QPC + 0x4e8, 24, cqn);     // cqn_rcv
    set(in, QPC + 0x500, 64, RING);    // dbr_addr, after the ring
    set(in, QPC + 0x565, 3, 3);        // rq_type: none
    set(in, QPC + 0x683, 1, 1);        // dbr_umem_valid
    set(in, QPC + 0x720, 32, umem->umem_id); // dbr_umem_id
    struct mlx5dv_devx_obj *qp = mlx5dv_devx_obj_create(ctx, in, sizeof(in), out, sizeof(out));
    if (qp == NULL) return fail("creating a crypto queue pair", -errno);
    l->seal_qpn = be24(out + 9);

    for (int op = INIT; op <= RTS; op++) {
        uint8_t to[272] = {0}, answer[16] = {0};
        set(to, 0, 16, op);
        set(to, 0x48, 24, l->seal_qpn);
        if (op == INIT) {
            set(to, QPC + 0x13, 2, 3);  // pm_state: migrated
            set(to, QPC + 0x1e8, 8, 1); // primary path: vhca_port_num
            set(to, QPC + 0x490, 2, 3); // rre, rwe
        } else if (op == RTR) {
            set(to, QPC + 0x40, 3, 1);  // mtu
            set(to, QPC + 0x43, 5, 30); // log_msg_max
            set(to, QPC + 0xa8, 24, l->seal_qpn); // remote_qpn
            set(to, QPC + 0xc0, 1, 1);  // primary path: fl, this host itself
            set(to, QPC + 0x1e8, 8, 1);
        } else {
            set(to, QPC + 0x100, 5, 16); // ack_timeout
            set(to, QPC + 0x38d, 3, 7);  // retry_count
            set(to, QPC + 0x390, 3, 7);  // rnr_retry
        }
        if (mlx5dv_devx_obj_modify(qp, to, sizeof(to), answer, sizeof(answer)))
            return fail("starting a crypto queue pair", -errno);
    }
    l->seals = mem;
    l->seal_doorbell = (uint32_t *)((uint8_t *)mem + RING) + 1; // the send half
    l->seal_bell = uar->reg_addr;
    return 0;
}

static int send_queue_open(struct lane *l) {
    struct ibv_cq *cq;
    uint32_t cqn;
    int rc = cq_open(&l->send_cq, &cq, &cqn);
    if (rc < 0) return rc;
    // A thread domain gives the queue a doorbell no other queue shares, so it needs no lock
    struct ibv_td_init_attr alone = {0};
    struct ibv_parent_domain_init_attr parent = {.pd = pd, .td = ibv_alloc_td(ctx, &alone)};
    struct ibv_pd *own = parent.td ? ibv_alloc_parent_domain(ctx, &parent) : NULL;
    if (own == NULL) return fail("getting a thread domain", -errno);
    struct ibv_qp_init_attr attr = {.send_cq = cq,
                                    .recv_cq = cq,
                                    .cap = {.max_send_wr = DEPTH, .max_send_sge = 2},
                                    .qp_type = IBV_QPT_RAW_PACKET};
    struct ibv_qp *qp = ibv_create_qp(own, &attr);
    if (qp == NULL) return fail("creating a raw Ethernet queue, which needs CAP_NET_RAW,", -errno);
    struct ibv_qp_attr init = {.qp_state = IBV_QPS_INIT, .port_num = 1}, rtr = {.qp_state = IBV_QPS_RTR},
                       rts = {.qp_state = IBV_QPS_RTS};
    if ((rc = ibv_modify_qp(qp, &init, IBV_QP_STATE | IBV_QP_PORT)) ||
        (rc = ibv_modify_qp(qp, &rtr, IBV_QP_STATE)) || (rc = ibv_modify_qp(qp, &rts, IBV_QP_STATE)))
        return fail("starting a raw Ethernet queue", -rc);
    struct mlx5dv_qp dv = {0};
    struct mlx5dv_obj obj = {.qp = {.in = qp, .out = &dv}};
    if (mlx5dv_init_obj(&obj, MLX5DV_OBJ_QP) || dv.sq.stride != 64)
        return fail("getting a send ring of 64-byte entries", -ENOTSUP);
    l->sends = dv.sq.buf;
    l->n_sends = dv.sq.wqe_cnt;
    l->send_qpn = qp->qp_num;
    l->send_doorbell = (uint32_t *)dv.dbrec + 1;
    l->send_bell = dv.bf.reg;
    return 0;
}

// Has the frames of the lanes' send queues leave by the wire. A device that manages its card's
// switch sends into the switch, which knows only the queues it has a rule for: DPDK makes such
// rules for its own. Any other function's frames take the way of all its traffic.
static int route_to_wire(uint16_t n) {
    struct ibv_device_attr attr;
    int rc = ibv_query_device(ctx, &attr);
    if (rc != 0) return fail("querying the device", -rc);
    if (attr.phys_port_cnt < 2) return 0; // a manager has one for each port of the switch
    struct {
        size_t size;
        uint8_t fields[128]; // outer headers, then misc, with the source queue at 65
    } all = {.size = 128}, one = {.size = 128};
    memset(all.fields + 65, 0xff, 3);
    struct mlx5dv_dr_domain *fdb = mlx5dv_dr_domain_create(ctx, MLX5DV_DR_DOMAIN_TYPE_FDB);
    if (fdb == NULL) return fail("opening the card's switch, which needs CAP_SYS_RAWIO,", -errno);
    // The root table cannot send to the wire itself
    struct mlx5dv_dr_table *root = mlx5dv_dr_table_create(fdb, 0), *next = mlx5dv_dr_table_create(fdb, 1);
    enum { MISC = 2 };
    struct mlx5dv_dr_matcher *in_root = root ? mlx5dv_dr_matcher_create(root, 0, MISC, (void *)&all) : NULL;
    struct mlx5dv_dr_matcher *in_next = next ? mlx5dv_dr_matcher_create(next, 0, MISC, (void *)&all) : NULL;
    struct mlx5dv_dr_action *to_next = next ? mlx5dv_dr_action_create_dest_table(next) : NULL;
    struct mlx5dv_dr_action *to_wire = mlx5dv_dr_action_create_dest_vport(fdb, 0xffff); // the uplink
    if (!in_root || !in_next || !to_next || !to_wire) return fail("adding to the card's switch", -errno);
    for (uint16_t i = 0; i < n; i++) {
        uint32_t qpn = htobe32(lanes[i].send_qpn << 8);
        memcpy(one.fields + 65, &qpn, 3);
        if (!mlx5dv_dr_rule_create(in_next, (void *)&one, 1, &to_wire) ||
            !mlx5dv_dr_rule_create(in_root, (void *)&one, 1, &to_next))
            return fail("routing a send queue to the wire", -errno);
    }
    return 0;
}

// Opens the verbs device under DPDK port `port`, or returns -ENODEV if it has none
static int device_open(uint16_t port) {
    struct rte_eth_dev_info info;
    int rc = rte_eth_dev_info_get(port, &info);
    if (rc < 0) return rc;
    const char *name = info.device ? rte_dev_name(info.device) : NULL;
    struct ibv_device **all = name ? ibv_get_device_list(NULL) : NULL;
    for (struct ibv_device **d = all; d && *d && ctx == NULL; d++) {
        char link[PATH_MAX], target[PATH_MAX];
        snprintf(link, sizeof(link), "%s/device", (*d)->ibdev_path);
        if (realpath(link, target) == NULL || strcmp(strrchr(target, '/') + 1, name) != 0) continue;
        struct mlx5dv_context_attr attr = {.flags = MLX5DV_CONTEXT_FLAGS_DEVX};
        ctx = mlx5dv_open_device(*d, &attr);
        rc = ctx ? 0 : -errno;
    }
    if (all) ibv_free_device_list(all);
    return ctx ? 0 : fail("opening the mlx5 device of the DPDK port", rc < 0 ? rc : -ENODEV);
}

// Creates a memory key whose address 0 is `head`, HEAD bytes, followed by `piece`
static int join(const uint8_t *head, const uint8_t *piece, uint32_t lkey, uint32_t *key) {
    enum { MKC = 0x80, KLM = 0x880 };
    uint8_t in[272 + 64] = {0}, out[16] = {0};
    set(in, 0, 16, 0x200);        // CREATE_MKEY
    set(in, 0x300, 32, 4);        // translations_octword_actual_size: two entries, in fours
    set(in, MKC + 0x14, 2, 3);    // lw, lr
    set(in, MKC + 0x16, 2, 2);    // access_mode: a list
    set(in, MKC + 0x20, 24, 0xffffff); // qpn: any
    set(in, MKC + 0x68, 24, pdn);
    set(in, MKC + 0xc0, 64, HEAD + PIECE);
    set(in, MKC + 0x1a0, 32, 4);  // translations_octword_size
    const struct {
        uint32_t bytes, lkey;
        uint64_t addr;
    } list[2] = {{htobe32(HEAD), htobe32(lkey), htobe64((uintptr_t)head)},
                 {htobe32(PIECE), htobe32(lkey), htobe64((uintptr_t)piece)}};
    memcpy(in + KLM / 8, list, sizeof(list));
    if (mlx5dv_devx_obj_create(ctx, in, sizeof(in), out, sizeof(out)) == NULL)
        return fail("joining a slot to its piece", -errno);
    *key = htobe32(be24(out + 9) << 8);
    return 0;
}

// Opens `n` lanes on the device of DPDK port `port`, writing where their slots start, SLOTS of
// them for each lane, and their pieces. Returns 0 or a negative errno, after which the process
// must not call again: what was opened stays open.
int qd_engine_open(uint16_t port, uint16_t n, uint8_t **slots_out, uint8_t **pieces_out) {
#ifndef __aarch64__
    return fail("finding a BlueField's Arm cores", -ENODEV);
#endif
    if (ctx != NULL) return fail("opening it a second time", -EBUSY);
    int rc = device_open(port);
    if (rc < 0) return rc;
    pd = ibv_alloc_pd(ctx);
    if (pd == NULL) return fail("getting a protection domain", -errno);
    struct mlx5dv_pd dv;
    struct mlx5dv_obj obj = {.pd = {.in = pd, .out = &dv}};
    if (mlx5dv_init_obj(&obj, MLX5DV_OBJ_PD)) return -ENOTSUP;
    pdn = dv.pdn;
    size_t size = (size_t)n * (SLOTS * SLOT + PIECES * PIECE);
    slots = rte_zmalloc("quinn_engine", size, 4096);
    lanes = rte_zmalloc("quinn_engine", n * sizeof(*lanes), 0);
    joined = rte_zmalloc("quinn_engine", (size_t)n * SLOTS * sizeof(*joined), 0);
    if (slots == NULL || lanes == NULL || joined == NULL) return fail("getting memory", -ENOMEM);
    pieces = slots + (size_t)n * SLOTS * SLOT;
    struct ibv_mr *mr = ibv_reg_mr(pd, slots, size, IBV_ACCESS_LOCAL_WRITE);
    if (mr == NULL) return fail("registering the slots", -errno);
    slots_lkey = htobe32(mr->lkey);
    for (size_t i = 0; i < (size_t)n * SLOTS; i++) {
        rc = join(slots + i * SLOT + HEAD_END - HEAD, pieces + i / COPIES * PIECE, mr->lkey, &joined[i]);
        if (rc < 0) return rc;
    }
    for (uint16_t i = 0; i < n; i++) {
        if ((rc = seal_queue_open(&lanes[i])) < 0 || (rc = send_queue_open(&lanes[i])) < 0) return rc;
    }
    *slots_out = slots;
    *pieces_out = pieces;
    return route_to_wire(n);
}

#ifdef __aarch64__
#define AES __attribute__((target("+aes")))
AES static uint8x16_t aes_block(const uint8_t *round_keys, int rounds, uint8x16_t block) {
    for (int i = 0; i < rounds - 1; i++)
        block = vaesmcq_u8(vaeseq_u8(block, vld1q_u8(round_keys + 16 * i)));
    return veorq_u8(vaeseq_u8(block, vld1q_u8(round_keys + 16 * (rounds - 1))),
                    vld1q_u8(round_keys + 16 * rounds));
}

// FIPS 197 5.2, for a key of 16 or 32 bytes
AES static void aes_expand(const uint8_t *key, int len, uint8_t *round_keys) {
    int nk = len / 4;
    uint8_t rcon = 1;
    memcpy(round_keys, key, len);
    for (int i = nk; i < 4 * (nk + 7); i++) {
        uint8_t w[4], s[16];
        uint32_t last;
        memcpy(&last, round_keys + 4 * (i - 1), 4);
        memcpy(w, &last, 4);
        if (i % 4 == 0 && (i % nk == 0 || nk == 8)) {
            // AESE under a zero key substitutes bytes, and moves none if all columns are alike
            vst1q_u8(s, vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(last)), vdupq_n_u8(0)));
            int turn = i % nk == 0;
            for (int j = 0; j < 4; j++) w[j] = s[(j + turn) % 4];
            if (turn) {
                w[0] ^= rcon;
                rcon = rcon << 1 ^ (rcon >> 7) * 0x1b;
            }
        }
        for (int j = 0; j < 4; j++) round_keys[4 * i + j] = round_keys[4 * (i - nk) + j] ^ w[j];
    }
}

// Protects `header`, of a packet whose payload starts with the 19 bytes `payload`, as RFC 9001
// 5.4 would once it is sealed: the sample is the 16 bytes of ciphertext that start 4 bytes
// after the packet number does, and ciphertext is the plaintext XOR AES(key, nonce | 2, 3, ...)
AES static void protect_early(const struct key *key, const uint8_t nonce[12], const uint8_t *payload,
                              uint8_t *header, int header_len) {
    int number_len = (header[0] & 3) + 1, skip = 4 - number_len;
    uint8_t counter[16], stream[32], mask[16];
    memcpy(counter, nonce, 12);
    memcpy(counter + 12, "\0\0\0\2", 4);
    vst1q_u8(stream, aes_block(key->seal, key->rounds, vld1q_u8(counter)));
    counter[15] = 3;
    vst1q_u8(stream + 16, aes_block(key->seal, key->rounds, vld1q_u8(counter)));
    uint8x16_t sample = veorq_u8(vld1q_u8(stream + skip), vld1q_u8(payload + skip));
    vst1q_u8(mask, aes_block(key->header, key->rounds, sample));
    header[0] ^= mask[0] & (header[0] & 0x80 ? 0x0f : 0x1f);
    for (int i = 0; i < number_len; i++) header[header_len - number_len + i] ^= mask[1 + i];
}
#else
static void aes_expand(const uint8_t *key, int len, uint8_t *round_keys) {
    (void)key, (void)len, (void)round_keys;
}
static void protect_early(const struct key *key, const uint8_t *nonce, const uint8_t *payload,
                          uint8_t *header, int header_len) {
    (void)key, (void)nonce, (void)payload, (void)header, (void)header_len;
}
#endif

// For the test in dpdk.rs, on Arm alone
void qd_engine_protect(const uint8_t *key, const uint8_t *header_key, int len, const uint8_t *nonce,
                       const uint8_t *payload, uint8_t *header, int header_len) {
    struct key k = {.rounds = len / 4 + 6};
    aes_expand(key, len, k.seal);
    aes_expand(header_key, len, k.header);
    protect_early(&k, nonce, payload, header, header_len);
}

// Gives the engine an AES-GCM key of 16 or 32 bytes, to use with a header protection key as
// long. Returns NULL if the device refuses.
struct key *qd_engine_key(const uint8_t *key, const uint8_t *header_key, uint16_t len) {
    enum { DEK = 0x80 };
    uint8_t in[272] = {0}, out[16] = {0};
    struct key *k = calloc(1, sizeof(*k));
    if (k == NULL) return NULL;
    set(in, 0, 16, 0xa00);          // CREATE_GENERAL_OBJECT
    set(in, 0x30, 16, 0xc);         // of the encryption key type
    set(in, DEK + 0x54, 4, len == 32); // key_size: 256 bits, or 128
    set(in, DEK + 0x5c, 4, 5);      // key_purpose: GCM
    set(in, DEK + 0x68, 24, pdn);
    memcpy(in + (DEK + 0x200) / 8 + 32 - len, key, len); // 128 bits go in the second half
    k->object = mlx5dv_devx_obj_create(ctx, in, sizeof(in), out, sizeof(out));
    if (k->object == NULL) {
        free(k);
        return NULL;
    }
    memcpy(&k->id, out + 8, 4);
    k->rounds = len / 4 + 6;
    aes_expand(key, len, k->seal);
    aes_expand(header_key, len, k->header);
    return k;
}

void qd_engine_key_free(struct key *key) {
    mlx5dv_devx_obj_destroy(key->object);
    free(key);
}

// Starts fetching what `qd_engine_post` reads of a key, which has long left the CPU's caches
void qd_engine_key_prefetch(const struct key *key) {
    for (size_t at = 0; at < sizeof(*key); at += 64) rte_prefetch0((const uint8_t *)key + at);
}

static void ring(volatile uint32_t *doorbell, volatile uint64_t *bell, uint64_t next, const void *last) {
    rte_io_wmb();
    *doorbell = htobe32(next & 0xffff);
    rte_io_wmb();
    *bell = *(const uint64_t *)last;
    // The page may be write-combining, where the write can wait in the CPU for milliseconds.
    // On Arm, DPDK's barriers order writes but do not push them out.
#ifdef __aarch64__
    __asm__ volatile("dsb st" : : : "memory");
#else
    rte_wmb();
#endif
}

struct qd_prepared {
    const struct key *key;
    uint16_t slot;       // in the lane
    uint16_t header_len; // of the QUIC header
    uint16_t head_len;   // of that and what follows it in the slot
    uint16_t tail_len;   // of what follows that in the slot's piece
    uint8_t nonce[12];
};

// Protects the headers of `n` packets and posts their seals. Their slots, which the caller has
// seen are free, hold their Ethernet, IPv4 and UDP headers at WIRE, and end their head at
// HEAD_END.
void qd_engine_post(uint16_t lane, const struct qd_prepared *packets, uint16_t n) {
    struct lane *l = &lanes[lane];
    struct seal_wqe *w = NULL;
    for (uint16_t i = 0; i < n; i++, l->posted++) {
        const struct qd_prepared *p = &packets[i];
        size_t slot_index = (size_t)lane * SLOTS + p->slot;
        uint8_t *slot = slots + slot_index * SLOT, *head = slot + HEAD_END - p->head_len;
        const uint8_t *piece = pieces + slot_index / COPIES * PIECE;
        // The payload's first 19 bytes, from the slot and then the piece
        uint8_t start[19], *header = slot + WIRE + FRAME_HEADERS;
        size_t here = p->head_len - p->header_len;
        if (here > sizeof(start)) here = sizeof(start);
        memcpy(start, head + p->header_len, here);
        memcpy(start + here, piece, sizeof(start) - here);
        memcpy(header, head, p->header_len);
        protect_early(p->key, p->nonce, start, header, p->header_len);
        uint32_t at = l->posted % DEPTH, sizes[2] = {htobe32(TAG), htobe32(p->header_len)};
        l->posts[at].slot = p->slot;
        l->posts[at].header = p->header_len;
        l->posts[at].plain = p->head_len + p->tail_len - p->header_len;
        memset(slot + SIDE, 0, 12);
        memcpy(slot + SIDE + 12, p->nonce, 12);
        memcpy(slot + SIDE + 24, sizes, 8);
        w = &l->seals[at];
        *w = (struct seal_wqe){
            .opcode = htobe32(0x2f | 0x6 << 24 | (uint32_t)(l->posted & 0xffff) << 8), // MMO, crypto
            .sq_ds = htobe32(l->seal_qpn << 8 | 4),
            .ctrl1 = htobe32(3 << 24), // AES-GCM, encrypt
            .ctrl2 = p->key->id,
            .side_lkey = slots_lkey,
            .side_addr = htobe64((uintptr_t)slot + SIDE),
            .src = {htobe32(p->head_len + p->tail_len), joined[slot_index], htobe64(HEAD - p->head_len)},
            .dst = {htobe32(p->head_len + p->tail_len + TAG), slots_lkey, htobe64((uintptr_t)slot + DST)},
        };
    }
    if (w == NULL) return;
    w->flags = htobe32(2 << 2); // the last one's completion stands for them all
    ring(l->seal_doorbell, l->seal_bell, l->posted, w);
}

// Moves `next`, the number after the last request complete, on past those complete by now.
// Returns 0, or the vendor syndrome and syndrome of one the device failed.
static uint32_t reap(struct cq *q, uint64_t *next) {
    uint32_t taken = q->taken, failed = 0;
    for (;; taken++) {
        const volatile uint8_t *entry = q->entries + 64 * (taken & (q->n - 1));
        uint8_t owner = entry[63];
        if ((owner & 1) != !!(taken & q->n) || owner >> 4 == 0xf) break;
        rte_io_rmb();
        if (owner >> 4) {
            failed = 1u << 16 | entry[54] << 8 | entry[55];
            break;
        }
        *next += (uint16_t)((entry[60] << 8 | entry[61]) + 1 - *next);
    }
    if (taken != q->taken) *q->doorbell = htobe32((q->taken = taken) & 0xffffff);
    return failed;
}

// Sends the lane's packets that the engine has sealed since the last call, writing how many
// it has sent in all and how many of those the NIC is done with, whose slots are free.
// The packets of one post are sent together. Returns 0, or what the device failed with,
// after which the lane is dead.
uint32_t qd_engine_turn(uint16_t lane, uint64_t *sent, uint64_t *done) {
    struct lane *l = &lanes[lane];
    uint64_t sealed = l->sent;
    uint32_t failed = reap(&l->seal_cq, &sealed);
    if (sealed != l->sent) {
        struct send_wqe *w = NULL;
        for (; l->sent != sealed; l->sent++) {
            uint32_t at = l->sent % DEPTH, header = l->posts[at].header;
            uintptr_t slot = (uintptr_t)slots + ((size_t)lane * SLOTS + l->posts[at].slot) * SLOT;
            w = &l->sends[l->sent & (l->n_sends - 1)];
            *w = (struct send_wqe){
                .opcode = htobe32((uint32_t)(l->sent & 0xffff) << 8 | 0x0a), // SEND
                .sq_ds = htobe32(l->send_qpn << 8 | 4),
                .checksums = htobe32(0xc0000000), // the NIC fills in IPv4's and UDP's
                .seg = {{htobe32(FRAME_HEADERS + header), slots_lkey, htobe64(slot + WIRE)},
                        {htobe32(l->posts[at].plain + TAG), slots_lkey, htobe64(slot + DST + header)}},
            };
        }
        w->flags = htobe32(2 << 2);
        ring(l->send_doorbell, l->send_bell, l->sent, w);
    }
    if (!failed) failed = reap(&l->send_cq, &l->done);
    *sent = l->sent;
    *done = l->done;
    return failed;
}
