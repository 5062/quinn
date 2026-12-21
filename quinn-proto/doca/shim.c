// Seals QUIC packets in place with the BlueField-3 AES-GCM engine (DOCA). Built only
// when `QUINN_BUILD_DOCA=1`; see build.rs and src/crypto/doca.rs. Every call except
// qd_doca_init comes from Rust under one lock, so the shim keeps global state.
//
// DOCA is loaded with dlopen instead of linked: the relay is built against Nix's
// glibc and rdma-core, whose loader never searches the system library paths that
// DOCA's own dependencies live in. By the first seal, DPDK's mlx5 driver has loaded
// Nix's libibverbs and libmlx5, which provide every verbs symbol DOCA imports, so
// DOCA binds to those copies by soname. Only libstdc++ comes from the system.
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <doca_aes_gcm.h>
#include <doca_buf.h>
#include <doca_buf_inventory.h>
#include <doca_ctx.h>
#include <doca_dev.h>
#include <doca_error.h>
#include <doca_mmap.h>
#include <doca_pe.h>

#define TAG 16
#define NONCE 12
// Tasks one seal may hold, at least the DPDK socket's 64-datagram burst.
#define MAX_BATCH 256

#define DOCA_FUNCTIONS(X)                                \
	X(doca_error_get_descr)                          \
	X(doca_devinfo_create_list)                      \
	X(doca_devinfo_destroy_list)                     \
	X(doca_aes_gcm_cap_task_encrypt_is_supported)    \
	X(doca_aes_gcm_cap_task_encrypt_is_tag_128_supported) \
	X(doca_dev_open)                                 \
	X(doca_pe_create)                                \
	X(doca_pe_progress)                              \
	X(doca_aes_gcm_create)                           \
	X(doca_aes_gcm_as_ctx)                           \
	X(doca_aes_gcm_task_encrypt_set_conf)            \
	X(doca_pe_connect_ctx)                           \
	X(doca_ctx_start)                                \
	X(doca_ctx_get_state)                            \
	X(doca_ctx_flush_tasks)                          \
	X(doca_aes_gcm_key_create)                       \
	X(doca_aes_gcm_key_destroy)                      \
	X(doca_mmap_create)                              \
	X(doca_mmap_set_memrange)                        \
	X(doca_mmap_add_dev)                             \
	X(doca_mmap_start)                               \
	X(doca_mmap_stop)                                \
	X(doca_mmap_destroy)                             \
	X(doca_buf_inventory_create)                     \
	X(doca_buf_inventory_start)                      \
	X(doca_buf_inventory_buf_get_by_args)            \
	X(doca_buf_dec_refcount)                         \
	X(doca_aes_gcm_task_encrypt_alloc_init)          \
	X(doca_aes_gcm_task_encrypt_as_task)             \
	X(doca_task_submit_ex)                           \
	X(doca_task_get_status)                          \
	X(doca_task_free)

#define DECLARE(name) static __typeof__(name) *p_##name;
DOCA_FUNCTIONS(DECLARE)

static struct doca_dev *dev;
static struct doca_pe *pe;
static struct doca_aes_gcm *gcm;
static struct doca_ctx *ctx;
static struct doca_buf_inventory *inventory;
static uint32_t completed, failed;

struct qd_doca_packet {
	uint8_t *start;       // the packet's first header byte
	uint32_t header_len;  // authenticated, not encrypted
	uint32_t payload_len; // encrypted; the 16-byte tag follows it
	uint8_t nonce[NONCE];
};

static void on_done(struct doca_aes_gcm_task_encrypt *task, union doca_data user, union doca_data ctx_data)
{
	(void)user, (void)ctx_data;
	struct doca_task *t = p_doca_aes_gcm_task_encrypt_as_task(task);
	if (p_doca_task_get_status(t) != DOCA_SUCCESS)
		failed++;
	p_doca_task_free(t);
	completed++;
}

static int fail(const char *what, doca_error_t err)
{
	fprintf(stderr, "quinn doca: %s: %s\n", what, p_doca_error_get_descr(err));
	return -1;
}

#define TRY(call)                                \
	do {                                     \
		doca_error_t e_ = (call);        \
		if (e_ != DOCA_SUCCESS)          \
			return fail(#call, e_);  \
	} while (0)

// Loads DOCA from `lib_dir` and opens the first device that seals with a
// 128-bit tag. Returns 0 on success; on failure, prints why and returns -1.
int qd_doca_init(const char *lib_dir)
{
	char path[512];
	const char *libs[] = {"/usr/lib/aarch64-linux-gnu/libstdc++.so.6", "libdoca_common.so.2",
			      "libdoca_aes_gcm.so.2"};
	void *handles[3];
	for (int i = 0; i < 3; i++) {
		if (libs[i][0] == '/')
			snprintf(path, sizeof path, "%s", libs[i]);
		else
			snprintf(path, sizeof path, "%s/%s", lib_dir, libs[i]);
		handles[i] = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
		if (!handles[i]) {
			fprintf(stderr, "quinn doca: %s\n", dlerror());
			return -1;
		}
	}
#define RESOLVE(name)                                                         \
	if (!(p_##name = (__typeof__(name) *)dlsym(handles[1], #name)) &&    \
	    !(p_##name = (__typeof__(name) *)dlsym(handles[2], #name))) {    \
		fprintf(stderr, "quinn doca: missing %s\n", #name);           \
		return -1;                                                    \
	}
	DOCA_FUNCTIONS(RESOLVE)

	struct doca_devinfo **list;
	uint32_t n;
	TRY(p_doca_devinfo_create_list(&list, &n));
	for (uint32_t i = 0; i < n && !dev; i++)
		if (p_doca_aes_gcm_cap_task_encrypt_is_supported(list[i]) == DOCA_SUCCESS &&
		    p_doca_aes_gcm_cap_task_encrypt_is_tag_128_supported(list[i]) == DOCA_SUCCESS)
			TRY(p_doca_dev_open(list[i], &dev));
	p_doca_devinfo_destroy_list(list);
	if (!dev) {
		fprintf(stderr, "quinn doca: no device seals AES-GCM with a 128-bit tag\n");
		return -1;
	}
	TRY(p_doca_pe_create(&pe));
	TRY(p_doca_aes_gcm_create(dev, &gcm));
	ctx = p_doca_aes_gcm_as_ctx(gcm);
	TRY(p_doca_aes_gcm_task_encrypt_set_conf(gcm, on_done, on_done, MAX_BATCH));
	TRY(p_doca_pe_connect_ctx(pe, ctx));
	doca_error_t started = p_doca_ctx_start(ctx);
	if (started == DOCA_ERROR_IN_PROGRESS) {
		enum doca_ctx_states state;
		do
			p_doca_pe_progress(pe);
		while (p_doca_ctx_get_state(ctx, &state) == DOCA_SUCCESS && state != DOCA_CTX_STATE_RUNNING);
	} else
		TRY(started);
	TRY(p_doca_buf_inventory_create(2 * MAX_BATCH, &inventory));
	TRY(p_doca_buf_inventory_start(inventory));
	return 0;
}

// A 16- or 32-byte AES key on the engine, or NULL.
void *qd_doca_key(const uint8_t *raw, size_t len)
{
	struct doca_aes_gcm_key *key = NULL;
	enum doca_aes_gcm_key_type type = len == 16 ? DOCA_AES_GCM_KEY_128 : DOCA_AES_GCM_KEY_256;
	if ((len != 16 && len != 32) || p_doca_aes_gcm_key_create(gcm, raw, type, &key) != DOCA_SUCCESS)
		return NULL;
	return key;
}

void qd_doca_key_free(void *key)
{
	p_doca_aes_gcm_key_destroy(key);
}

// Makes [addr, addr + len) readable and writable by the engine, or returns NULL.
// The memory must stay allocated until qd_doca_unregister.
void *qd_doca_register(void *addr, size_t len)
{
	struct doca_mmap *mmap;
	if (p_doca_mmap_create(&mmap) != DOCA_SUCCESS)
		return NULL;
	if (p_doca_mmap_set_memrange(mmap, addr, len) != DOCA_SUCCESS || p_doca_mmap_add_dev(mmap, dev) != DOCA_SUCCESS ||
	    p_doca_mmap_start(mmap) != DOCA_SUCCESS) {
		p_doca_mmap_destroy(mmap);
		return NULL;
	}
	return mmap;
}

void qd_doca_unregister(void *mmap)
{
	p_doca_mmap_stop(mmap);
	p_doca_mmap_destroy(mmap);
}

// Seals `n` packets of registered memory in place under one key and waits for all
// of them. Returns 0 when every packet sealed, -1 when any did not; then some
// packets may hold ciphertext and others plaintext, so the caller must not send them.
int qd_doca_seal(void *mmap, void *key, const struct qd_doca_packet *packets, uint32_t n)
{
	struct doca_buf *bufs[2 * MAX_BATCH];
	uint32_t submitted = 0, held = 0;
	int ok = n <= MAX_BATCH;
	completed = failed = 0;
	for (uint32_t i = 0; ok && i < n; i++) {
		const struct qd_doca_packet *p = &packets[i];
		uint32_t sealed = p->header_len + p->payload_len;
		struct doca_buf *src, *dst;
		struct doca_aes_gcm_task_encrypt *task;
		if (p_doca_buf_inventory_buf_get_by_args(inventory, mmap, p->start, sealed, p->start, sealed, &src) !=
		    DOCA_SUCCESS) {
			ok = 0;
			break;
		}
		bufs[held++] = src;
		// The destination is the same bytes, with room for the tag after the payload.
		if (p_doca_buf_inventory_buf_get_by_args(inventory, mmap, p->start, sealed + TAG, p->start, 0, &dst) !=
		    DOCA_SUCCESS) {
			ok = 0;
			break;
		}
		bufs[held++] = dst;
		if (p_doca_aes_gcm_task_encrypt_alloc_init(gcm, src, dst, key, p->nonce, NONCE, TAG, p->header_len,
							     (union doca_data){.u64 = i}, &task) != DOCA_SUCCESS) {
			ok = 0;
			break;
		}
		if (p_doca_task_submit_ex(p_doca_aes_gcm_task_encrypt_as_task(task), DOCA_TASK_SUBMIT_FLAG_NONE) !=
		    DOCA_SUCCESS) {
			p_doca_task_free(p_doca_aes_gcm_task_encrypt_as_task(task));
			ok = 0;
			break;
		}
		submitted++;
	}
	p_doca_ctx_flush_tasks(ctx);
	while (completed < submitted)
		p_doca_pe_progress(pe);
	for (uint32_t i = 0; i < held; i++)
		p_doca_buf_dec_refcount(bufs[i], NULL);
	return ok && !failed ? 0 : -1;
}
