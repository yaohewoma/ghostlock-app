/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OPPO K7x / PERM00 / MT6853 / 4.14.186+ (F.20, build 2025-10-16)
 * runtime symbol resolver.
 *
 * kbase = runtime VA of _text = link 0xffffff8008080000 + KASLR slide.
 * Function addresses are NOT hardcoded: F20 kallsyms retains all T/t symbols
 * and kallsyms_lookup_name() is EXPORT_SYMBOL_GPL on this kernel, so resolve
 * functions by name at load time.  Only stripped data symbols (KALLSYMS_ALL=n)
 * need link offsets from the F20 RELA/disassembly analysis.
 */
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/kallsyms.h>

#include "s15_addr.h"

unsigned long ksu_s15_kbase;
module_param_named(kbase, ksu_s15_kbase, ulong, 0400);
MODULE_PARM_DESC(kbase, "runtime VA of kernel _text");

typedef unsigned long (*kallsyms_lookup_name_fn)(const char *name);
static kallsyms_lookup_name_fn ksu_kln;

/* F20 data-only symbols.  Functions must never be added here: kallsyms is
 * authoritative and a stale function offset would silently corrupt control
 * flow.  off=0 means "unknown, resolve by name only". */
struct k7x_data_sym { const char *name; unsigned long off; };
static const struct k7x_data_sym k7x_data_table[] = {
    /* F20 task_struct cred slots 0x7d0/0x7d8 and "swapper" at +0x7e0;
     * init_task found from the RELA pair in init_task.real_cred/cred. */
    { "init_task", 0x02BCB880 },
    { "init_cred", 0x02BD7148 },
    /* selinux_state: selinux_init stores xzr,xzr at 0x...b240868 and sets
     * enforcing at +1. */
    { "selinux_state", 0x031C0868 },
    { "selinux_enforcing", 0x031C0868 },
    /* ashmem misc/fops (not needed by KSU core, kept for diagnostics) */
    { "ashmem_misc", 0x02BC31F0 },
    { "ashmem_misc_fops", 0x02BC3200 },
    { "ashmem_fops", 0x02BC32B8 },
    /* TODO(F20): derive via RELA before enabling features that need these. */
    /* F20 el0_svc: adrp x27, 0xffffff8009cdf000; ldr x16,[x27,x26,lsl#3]
     * in oplus_root_check.  Entries point at *.cfi_jt stubs. */
    { "sys_call_table", 0x01C5F000 },
    /* el0_svc_compat: adrp x27, 0xffffff8009ce2000; 435 entries. */
    { "compat_sys_call_table", 0x01C62000 },
    { "init_nsproxy", 0 },
    { "init_uts_ns", 0 },
    { "init_pid_ns", 0 },
    { "tasklist_lock", 0 },
    { "security_hook_heads", 0 },
    { "tracepoint_srcu", 0 },
    { "__tracepoint_sys_enter", 0 },
    { "selinux_blob_sizes", 0 },
};

unsigned long s15_lookup_link_offset(const char *name)
{
    int i;
    for (i = 0; i < ARRAY_SIZE(k7x_data_table); i++)
        if (strcmp(k7x_data_table[i].name, name) == 0)
            return k7x_data_table[i].off;
    return 0;
}

static int k7x_name_is_data(const char *name)
{
    return strcmp(name, "init_task") == 0 ||
           strcmp(name, "init_cred") == 0 ||
           strcmp(name, "init_nsproxy") == 0 ||
           strcmp(name, "init_uts_ns") == 0 ||
           strcmp(name, "init_pid_ns") == 0 ||
           strcmp(name, "tasklist_lock") == 0 ||
           strcmp(name, "sys_call_table") == 0 ||
           strcmp(name, "compat_sys_call_table") == 0 ||
           strcmp(name, "security_hook_heads") == 0 ||
           strcmp(name, "tracepoint_srcu") == 0 ||
           strcmp(name, "__tracepoint_sys_enter") == 0 ||
           strcmp(name, "selinux_state") == 0 ||
           strcmp(name, "selinux_enforcing") == 0 ||
           strcmp(name, "selinux_blob_sizes") == 0;
}

unsigned long s15_runtime_addr(const char *name)
{
    unsigned long off;
    unsigned long addr = 0;

    if (!name)
        return 0;

    /* Data symbols: kallsyms may still know some (e.g. modules), try it
     * first, then fall back to the F20 link offset. */
    if (ksu_kln && !k7x_name_is_data(name)) {
        addr = ksu_kln(name);
        if (addr)
            return addr;
        /* F20 aliases: newer/older spelling differences. */
        if (!strcmp(name, "__flush_icache_range")) {
            addr = ksu_kln("flush_icache_range");
            if (addr)
                return addr;
        }
        if (!strcmp(name, "strncpy_from_unsafe_user")) {
            addr = ksu_kln("strncpy_from_unsafe");
            if (addr)
                return addr;
        }
        if (!strcmp(name, "alloc_file_pseudo")) {
            addr = ksu_kln("alloc_file");
            if (addr)
                return addr; /* signature differs; callers must be audited */
        }
        if (!strcmp(name, "refcount_dec_and_test_checked")) {
            addr = ksu_kln("refcount_dec_and_test");
            if (addr)
                return addr;
        }
        if (!strcmp(name, "refcount_inc_not_zero_checked")) {
            addr = ksu_kln("refcount_inc_not_zero");
            if (addr)
                return addr;
        }
    }

    off = s15_lookup_link_offset(name);
    if (off && ksu_s15_kbase)
        return ksu_s15_kbase + off;

    if (ksu_kln)
        addr = ksu_kln(name);
    return addr;
}

int ksu_k7x_resolver_init(void)
{
    if (!ksu_kln)
        ksu_kln = (kallsyms_lookup_name_fn)kallsyms_lookup_name;
    if (!ksu_kln) {
        pr_err("k7x: kallsyms_lookup_name unavailable\n");
        return -ENOENT;
    }
    {
        /* If the caller supplied _stext (kallsyms commonly exposes only
         * that), convert to the _text base used by all F20 offsets. */
        unsigned long rounded = ksu_s15_kbase & ~0x1fffffUL;
        if (ksu_s15_kbase == rounded + 0x1000)
            ksu_s15_kbase = rounded + 0x080000;
    }
    if (!ksu_s15_kbase) {
        /* Derive _text from the REAL function body (0x...8349338), not its
         * .cfi_jt alias in the module-export area (0x...96ba088). */
        unsigned long kln = ksu_kln("kallsyms_lookup_name");
        if (kln)
            ksu_s15_kbase = kln - 0x002C9338UL;
    }
    if (!s15_kbase_valid())
        pr_warn("k7x: kbase invalid (0x%lx); pass kbase=<runtime _text VA>\n",
                ksu_s15_kbase);
    pr_info("k7x: resolver kbase=0x%lx kln=0x%lx\n", ksu_s15_kbase,
            (unsigned long)ksu_kln);
    return 0;
}
