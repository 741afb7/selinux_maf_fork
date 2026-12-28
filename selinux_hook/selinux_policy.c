/* SPDX-License-Identifier: GPL-3.0-or-later */

#include "selinux_policy.h"

#include <kallsyms.h>
#include <kputils.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <uapi/asm-generic/errno.h>

#define CLEAN_SIDTAB_ALLOC_SIZE 0x4000
#define CLEAN_CONTEXT_MAX 4096

struct policydb;

enum {
    SELINUX_EBITMAP_NODE_SIZE = 64,
    SELINUX_EBITMAP_UNIT_NUMS =
        (SELINUX_EBITMAP_NODE_SIZE - sizeof(void *) - sizeof(u32)) /
        sizeof(unsigned long),
};

struct ebitmap_node {
    struct ebitmap_node *next;
    unsigned long maps[SELINUX_EBITMAP_UNIT_NUMS];
    u32 startbit;
};

struct ebitmap {
    struct ebitmap_node *node;
    u32 highbit;
};

struct mls_level {
    u32 sens;
    struct ebitmap cat;
};

struct mls_range {
    struct mls_level level[2];
};

struct context {
    u32 user;
    u32 role;
    u32 type;
    u32 len;
    struct mls_range range;
    char *str;
    u32 hash;
};

typedef int (*policydb_load_isids_fn)(struct policydb *policydb, void *sidtab);
typedef int (*string_to_context_struct_fn)(struct policydb *policydb, void *sidtab,
                                           char *scontext, struct context *context,
                                           u32 def_sid);
typedef int (*sidtab_context_to_sid_fn)(void *sidtab, struct context *context,
                                        u32 *out_sid);
typedef void (*sidtab_destroy_fn)(void *sidtab);
typedef void *(*vmalloc_fn_t)(unsigned long size);
typedef void (*vfree_fn_t)(const void *addr);

static policydb_load_isids_fn g_policydb_load_isids;
static string_to_context_struct_fn g_string_to_context_struct;
static sidtab_context_to_sid_fn g_sidtab_context_to_sid;
static sidtab_destroy_fn g_sidtab_destroy;
static vmalloc_fn_t g_vmalloc;
static vfree_fn_t g_vfree;
static void *g_clean_policydb;
static void *g_clean_sidtab;
static bool g_backend_resolved;
static bool g_clean_context_ready;

/* KPMs cannot assume KernelPatch's internal baselib helpers are exported.
 * Keep these two tiny routines local so the new object has no hidden loader
 * dependency on lib_memcpy/lib_memset. */
static void policy_memset(void *dst, int value, size_t len)
{
    unsigned char *out = (unsigned char *)dst;

    while (out && len) {
        *out++ = (unsigned char)value;
        len--;
    }
}

static void policy_memcpy(void *dst, const void *src, size_t len)
{
    unsigned char *out = (unsigned char *)dst;
    const unsigned char *in = (const unsigned char *)src;

    if (!out || !in)
        return;
    while (len) {
        *out++ = *in++;
        len--;
    }
}

static unsigned long resolve(const char *name)
{
    return selinux_hook_lookup_symbol(name);
}

static void resolve_once(void)
{
    if (g_backend_resolved)
        return;
    g_backend_resolved = true;

    g_policydb_load_isids = (policydb_load_isids_fn)resolve("policydb_load_isids");
    g_string_to_context_struct = (string_to_context_struct_fn)resolve("string_to_context_struct");
    g_sidtab_context_to_sid = (sidtab_context_to_sid_fn)resolve("sidtab_context_to_sid");
    g_sidtab_destroy = (sidtab_destroy_fn)resolve("sidtab_destroy");
    g_vmalloc = (vmalloc_fn_t)resolve("vmalloc");
    if (!g_vmalloc)
        g_vmalloc = (vmalloc_fn_t)resolve("vmalloc_noprof");
    g_vfree = (vfree_fn_t)resolve("vfree");
}

bool selinux_policy_backend_set(void *policydb)
{
    int rc;

    if (g_clean_context_ready)
        return true;
    if (!policydb)
        return false;

    resolve_once();
    if (!g_policydb_load_isids || !g_string_to_context_struct ||
        !g_sidtab_context_to_sid || !g_vmalloc || !g_vfree)
        return false;

    g_clean_sidtab = g_vmalloc(CLEAN_SIDTAB_ALLOC_SIZE);
    if (!g_clean_sidtab)
        return false;
    policy_memset(g_clean_sidtab, 0, CLEAN_SIDTAB_ALLOC_SIZE);

    rc = g_policydb_load_isids((struct policydb *)policydb, g_clean_sidtab);
    if (rc) {
        if (g_sidtab_destroy)
            g_sidtab_destroy(g_clean_sidtab);
        g_vfree(g_clean_sidtab);
        g_clean_sidtab = NULL;
        return false;
    }

    g_clean_policydb = policydb;
    g_clean_context_ready = true;
    pr_info("[selinux_hook] CLEAN context backend ready policydb=%px sidtab=%px\n",
            g_clean_policydb, g_clean_sidtab);
    return true;
}

bool selinux_policy_backend_ready(void)
{
    return g_clean_context_ready;
}

int selinux_policy_context_to_sid(const char *scontext, u32 scontext_len,
                                 u32 *out_sid, gfp_t gfp)
{
    char text[CLEAN_CONTEXT_MAX];
    struct context context;
    u32 len;
    int rc;

    (void)gfp;
    if (!g_clean_context_ready || !scontext || !out_sid)
        return -ENOSYS;
    if (!scontext_len || scontext_len >= CLEAN_CONTEXT_MAX)
        return -EINVAL;

    len = scontext_len;
    while (len && (scontext[len - 1] == '\0' || scontext[len - 1] == '\n'))
        len--;
    if (!len || len >= CLEAN_CONTEXT_MAX)
        return -EINVAL;

    policy_memset(text, 0, sizeof(text));
    policy_memcpy(text, scontext, len);
    policy_memset(&context, 0, sizeof(context));

    rc = g_string_to_context_struct((struct policydb *)g_clean_policydb,
                                    g_clean_sidtab, text, &context, 0);
    if (rc)
        return rc;
    return g_sidtab_context_to_sid(g_clean_sidtab, &context, out_sid);
}

void selinux_policy_backend_destroy(void)
{
    if (g_clean_sidtab && g_sidtab_destroy)
        g_sidtab_destroy(g_clean_sidtab);
    if (g_clean_sidtab && g_vfree)
        g_vfree(g_clean_sidtab);
    g_clean_sidtab = NULL;
    g_clean_policydb = NULL;
    g_clean_context_ready = false;
}
