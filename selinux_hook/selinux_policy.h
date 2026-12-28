/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef __SELINUX_MAF_POLICY_H
#define __SELINUX_MAF_POLICY_H

#include <ktypes.h>

/* Shared resolver implemented by selinux_hook.c.  Keeping symbol lookup in
 * the existing object avoids adding a new KPM-loader external dependency. */
unsigned long selinux_hook_lookup_symbol(const char *name);

/* Build a sidtab for the already parsed clean policydb. */
bool selinux_policy_backend_set(void *policydb);
bool selinux_policy_backend_ready(void);

/* Validate a context against the clean policy and return its clean SID. */
int selinux_policy_context_to_sid(const char *scontext, u32 scontext_len,
                                 u32 *out_sid, gfp_t gfp);

void selinux_policy_backend_destroy(void);

#endif /* __SELINUX_MAF_POLICY_H */
