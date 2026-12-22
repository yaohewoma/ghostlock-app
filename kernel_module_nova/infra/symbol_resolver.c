// SPDX-License-Identifier: GPL-2.0
/*
 * S15 (vivo PD2203, 4.19.152-perf+) symbol resolver.
 *
 * Replaces the upstream resolver: vivo strips sensitive symbols from kallsyms
 * and does not export kallsyms_lookup_name. All critical symbols come from a
 * hardcoded link-offset table (see infra/s15_addr.c), with runtime
 * kallsyms_lookup_name as fallback for symbols vivo kept.
 */
#include <linux/kallsyms.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/version.h>

#include "infra/symbol_resolver.h"
#include "infra/s15_addr.h"

unsigned long find_kernel_symbol_exact(const char *symbol_name)
{
    if (!symbol_name || !symbol_name[0])
        return 0;

    /* F20 exports kallsyms_lookup_name, so function symbols resolve even
     * when kbase was not supplied.  Only stripped *data* symbols need the
     * kbase link-offset table; s15_runtime_addr() derives kbase from kln. */
    return s15_runtime_addr(symbol_name);
}

void *ksu_resolve_symbol_for_functable_hook(const char *symbol_name)
{
    /* 4.19 vivo kernel: no CFI, no .cfi_jt trampolines — direct lookup */
    return (void *)find_kernel_symbol_exact(symbol_name);
}

/*
 * Resolve @count kernel image symbols. NULL entries in @names are skipped.
 * @addrs[i] is 0 for names that do not resolve. Returns the number of
 * resolved names, or -errno. (S15: batch kallsyms walk is unnecessary —
 * find_kernel_symbol_exact() already covers kbase-table + kallsyms lookup.)
 */
int ksu_lookup_kernel_symbols(const char *const *names, unsigned long *addrs, u32 count)
{
    u32 i;
    int resolved = 0;

    if (!names || !addrs)
        return -EINVAL;

    for (i = 0; i < count; i++) {
        addrs[i] = 0;
        if (!names[i])
            continue;
        addrs[i] = find_kernel_symbol_exact(names[i]);
        if (addrs[i])
            resolved++;
    }
    return resolved;
}

void __init ksu_init_symbol_resolver()
{
    pr_info("ksu_s15: resolver ready, kbase=0x%lx\n", ksu_s15_kbase);
    if (!s15_kbase_valid())
        pr_warn("ksu_s15: kbase unset — load with: insmod ksu_raw.ko kbase=0x<runtime _text VA>\n");
}
