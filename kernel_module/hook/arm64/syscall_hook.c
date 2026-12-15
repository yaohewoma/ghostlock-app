#ifdef __aarch64__

#include "../syscall_hook.h"

#include <linux/kallsyms.h>
#include <linux/mutex.h>
#include <linux/compat.h>
#include <asm/cacheflush.h>
#include "infra/symbol_resolver.h"
#include "infra/s15_addr.h"
#include "../patch_memory.h"
#include "arch.h"

/* S15: the vivo kernel table has 435 entries; the build tree may define more.
 * Clamp to the real table size so the ni-slot scan never reads OOB. */
#ifndef KSU_S15_NR_SYSCALLS
#define KSU_S15_NR_SYSCALLS 435
#endif
#undef __NR_syscalls
#define __NR_syscalls KSU_S15_NR_SYSCALLS
#include "klog.h" // IWYU pragma: keep

syscall_fn_t *ksu_syscall_table = NULL;          /* shadow: original entries */
syscall_fn_t *ksu_compat_syscall_table = NULL;   /* compat shadow */
static syscall_fn_t *ksu_live_syscall_table;     /* actual kernel table */
static syscall_fn_t *ksu_live_compat_syscall_table;
int ksu_dispatcher_nr = -1;

/* Defined with the direct-wrapper helpers below; used by the orig-call path. */
static int ksu_k7x_compat_nr(int nr64);

/* F20: live entries are CFI jump-table stubs.  Once a slot is overwritten,
 * generic bridge/sucompat code calling ksu_syscall_table[nr](regs) would
 * recurse into our wrapper.  Keep a full shadow copy of the original table
 * and make ksu_syscall_table point at it after init. */
static syscall_fn_t ksu_orig_syscall_table[KSU_S15_NR_SYSCALLS];
#ifdef CONFIG_COMPAT
static syscall_fn_t ksu_orig_compat_syscall_table[KSU_S15_NR_SYSCALLS];
#endif

/* Legacy 4.14 table ABI: long sys_foo(unsigned long a0..a5).  Cast through
 * a six-argument prototype; the caller's saved pt_regs provides exactly the
 * x0-x5 values userspace passed at syscall entry.  Do not call the table
 * entry with regs as its first argument. */
typedef long (*k7x_legacy_syscall_fn_t)(unsigned long, unsigned long,
                                        unsigned long, unsigned long,
                                        unsigned long, unsigned long);

long __nocfi ksu_k7x_invoke_legacy_syscall(syscall_fn_t fn,
                                           const struct pt_regs *regs)
{
    k7x_legacy_syscall_fn_t legacy = (k7x_legacy_syscall_fn_t)fn;

    if (!legacy || !regs)
        return -ENOSYS;
    return legacy(regs->regs[0], regs->regs[1], regs->regs[2],
                  regs->regs[3], regs->regs[4], regs->regs[5]);
}

/* KSU handlers pass the logical 64-bit NR.  For a compat task select the
 * corresponding 32-bit table entry; unsupported compat calls fall back to
 * the native table only when the wrapper itself was not installed there. */
long __nocfi ksu_k7x_invoke_syscall_nr(int nr, const struct pt_regs *regs)
{
    syscall_fn_t fn = NULL;

    if (nr < 0 || nr >= KSU_S15_NR_SYSCALLS)
        return -ENOSYS;
#ifdef CONFIG_COMPAT
    if (is_compat_task()) {
        int cnr = ksu_k7x_compat_nr(nr);
        if (cnr >= 0 && cnr < KSU_S15_NR_SYSCALLS)
            fn = ksu_orig_compat_syscall_table[cnr];
    }
#endif
    if (!fn)
        fn = ksu_orig_syscall_table[nr];
    return ksu_k7x_invoke_legacy_syscall(fn, regs);
}

/* Hook registration table — read with READ_ONCE from tracepoint/dispatcher
 * context, written with WRITE_ONCE from init/exit context. */
static ksu_syscall_hook_fn syscall_hooks[__NR_syscalls];

// Track all hooked syscall entries for restoration.
// Protected by hooked_entries_lock.
struct syscall_hook_entry {
    int nr;
    syscall_fn_t orig;
};

static DEFINE_MUTEX(hooked_entries_lock);
static struct syscall_hook_entry hooked_entries[16];
static int hooked_count = 0;

static int patch_syscall_table_ex(syscall_fn_t *table, int nr, syscall_fn_t fn,
                                  const char *kind)
{
    if (!table)
        return -ENOENT;
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;

    pr_info("patch %s syscall %d, 0x%lx -> 0x%lx\n", kind, nr,
            (unsigned long)READ_ONCE(table[nr]), (unsigned long)fn);

    if (ksu_patch_text(&table[nr], &fn, sizeof(fn),
                       KSU_PATCH_TEXT_FLUSH_DCACHE | KSU_PATCH_TEXT_FLUSH_ICACHE)) {
        pr_err("patch %s syscall %d failed\n", kind, nr);
        return -EIO;
    }
    if (READ_ONCE(table[nr]) != fn) {
        pr_err("patch %s syscall %d verify failed: now 0x%lx expected 0x%lx\n",
               kind, nr, (unsigned long)READ_ONCE(table[nr]), (unsigned long)fn);
        return -EIO;
    }
    return 0;
}

static int patch_syscall_table(int nr, syscall_fn_t fn)
{
    return patch_syscall_table_ex(ksu_live_syscall_table, nr, fn, "native");
}

// Direct syscall table patching: overwrite syscall_table[nr] with fn,
// save original to *old, and record for restoration at module exit.
void ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    if (ksu_syscall_table == NULL)
        return;
    if (nr < 0 || nr >= __NR_syscalls) {
        pr_info("invalid nr: %d\n", nr);
        return;
    }

    mutex_lock(&hooked_entries_lock);

    syscall_fn_t orig = READ_ONCE(ksu_live_syscall_table[nr]);
    if (old)
        *old = orig;

    // Record for later restoration
    int i;
    bool found = false, added = false;
    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr) {
            found = true;
            break;
        }
    }
    if (!found) {
        if (hooked_count < ARRAY_SIZE(hooked_entries)) {
            hooked_entries[hooked_count].nr = nr;
            hooked_entries[hooked_count].orig = orig;
            hooked_count++;
            added = true;
        } else {
            pr_warn("hooked_entries full, cannot track syscall %d for restoration\n", nr);
        }
    }

    if (patch_syscall_table(nr, fn)) {
        /* Do not leave syscall_hooks[nr] set: the direct wrapper would never
         * run, but a later unhook could restore a partially recorded slot. */
        if (added)
            hooked_count--;
        if (old)
            *old = NULL;
    }

    mutex_unlock(&hooked_entries_lock);
}

// Restore syscall_table[nr] to its original value and remove from tracking list.
void ksu_syscall_table_unhook(int nr)
{
    int i;

    if (ksu_syscall_table == NULL)
        return;
    if (nr < 0 || nr >= __NR_syscalls)
        return;

    mutex_lock(&hooked_entries_lock);

    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr) {
            patch_syscall_table(nr, hooked_entries[i].orig);
            // Remove entry by swapping with last
            hooked_entries[i] = hooked_entries[--hooked_count];
            mutex_unlock(&hooked_entries_lock);
            pr_info("unhooked syscall %d\n", nr);
            return;
        }
    }

    mutex_unlock(&hooked_entries_lock);
    pr_warn("syscall %d not found in hooked entries\n", nr);
}

static int __init ksu_find_ni_syscall_slots(int *out_slots, int max_slots)
{
    unsigned long ni_syscall;
    int i, count = 0;

    if (!ksu_syscall_table || max_slots <= 0)
        return 0;

    ni_syscall = (unsigned long)ksu_resolve_symbol_for_functable_hook("__arm64_sys_ni_syscall");

    pr_info("sys_ni_syscall: 0x%lx\n", ni_syscall);

    if (!ni_syscall)
        return 0;

    for (i = 0; i < __NR_syscalls && count < max_slots; i++) {
        if ((unsigned long)ksu_syscall_table[i] == ni_syscall) {
            out_slots[count++] = i;
            pr_info("ni_syscall %d: %d\n", count, i);
        }
    }

    return count;
}

// Unified dispatcher: reads original NR from x8, dispatches to handler.
// Validates that syscallno matches our dispatcher slot (i.e. we redirected it),
// otherwise it's a spurious call — return -ENOSYS.
static long __nocfi ksu_syscall_dispatcher(const struct pt_regs *regs)
{
    if (regs->syscallno != ksu_dispatcher_nr)
        return -ENOSYS;

    int orig_nr = (int)PT_REGS_ORIG_SYSCALL(regs);

    if (regs->syscallno == orig_nr)
        return -ENOSYS;

    // Restore registers to original state before dispatching
    ((struct pt_regs *)regs)->syscallno = orig_nr;
    PT_REGS_ORIG_SYSCALL((struct pt_regs *)regs) = orig_nr;

    if (likely(orig_nr >= 0 && orig_nr < __NR_syscalls)) {
        ksu_syscall_hook_fn fn = READ_ONCE(syscall_hooks[orig_nr]);
        if (likely(fn))
            return fn(orig_nr, regs);
    }

    return -ENOSYS;
}

// Register a handler and patch the live syscall slot directly.  K7x has
// CONFIG_HAVE_SYSCALL_TRACEPOINTS=y but CONFIG_FTRACE_SYSCALLS is off, so
// __tracepoint_sys_enter does not exist and the dispatcher-redirect route
// cannot be used.  Direct wrappers preserve the same handler ABI.
/* Compat numbers (asm/unistd32.h) differ from asm-generic for several calls. */
#define K7X_COMPAT_NR_execve      11
#define K7X_COMPAT_NR_execveat   387
#define K7X_COMPAT_NR_faccessat  334
#define K7X_COMPAT_NR_fstatat64  327
#define K7X_COMPAT_NR_setresuid32 208
#define K7X_COMPAT_NR_reboot      88

static int ksu_k7x_compat_nr(int nr64)
{
    switch (nr64) {
    /* execve/execveat need a full compat_uptr_t argv/envp conversion in the
     * common sucompat code.  Until that is implemented, do not patch their
     * compat entries: silently misreading 32-bit pointer arrays is worse. */
    case __NR_newfstatat: return K7X_COMPAT_NR_fstatat64;
    case __NR_faccessat: return K7X_COMPAT_NR_faccessat;
    case __NR_setresuid: return K7X_COMPAT_NR_setresuid32;
    case __NR_reboot: return K7X_COMPAT_NR_reboot;
    default: return -1;
    }
}

static syscall_fn_t ksu_k7x_orig_for(int nr, bool compat)
{
#ifdef CONFIG_COMPAT
    if (compat && nr >= 0 && nr < KSU_S15_NR_SYSCALLS)
        return ksu_orig_compat_syscall_table[nr];
#endif
    return ksu_orig_syscall_table[nr];
}

/* Table entry ABI is sys_*(unsigned long x0..x5), NOT fn(pt_regs *).
 * The saved user registers live at the top of this task's kernel stack. */
#define KSU_DEFINE_DIRECT_WRAPPER(_name, _nr)                                              \
    static long __nocfi ksu_direct_##_name(unsigned long a0, unsigned long a1,             \
                                           unsigned long a2, unsigned long a3,             \
                                           unsigned long a4, unsigned long a5)             \
    {                                                                                      \
        struct pt_regs *regs = task_pt_regs(current);                                      \
        bool compat = is_compat_task();                                                    \
        int orig_nr = compat ? ksu_k7x_compat_nr(_nr) : (_nr);                             \
        ksu_syscall_hook_fn fn = READ_ONCE(syscall_hooks[_nr]);                            \
        (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;                        \
        if (!regs)                                                                         \
            return -EFAULT;                                                                \
        if (orig_nr < 0)                                                                   \
            orig_nr = (_nr);                                                               \
        return fn ? fn(_nr, regs) :                                                        \
                    ksu_syscall_orig_fn(ksu_k7x_orig_for(orig_nr, compat), regs);           \
    }

KSU_DEFINE_DIRECT_WRAPPER(setresuid, __NR_setresuid)
KSU_DEFINE_DIRECT_WRAPPER(execve, __NR_execve)
KSU_DEFINE_DIRECT_WRAPPER(execveat, __NR_execveat)
KSU_DEFINE_DIRECT_WRAPPER(newfstatat, __NR_newfstatat)
KSU_DEFINE_DIRECT_WRAPPER(faccessat, __NR_faccessat)
KSU_DEFINE_DIRECT_WRAPPER(reboot, __NR_reboot)

static syscall_fn_t ksu_direct_wrapper_for(int nr)
{
    switch (nr) {
    case __NR_setresuid:
        return (syscall_fn_t)(void *)ksu_direct_setresuid;
    case __NR_execve:
        return (syscall_fn_t)(void *)ksu_direct_execve;
    case __NR_execveat:
        return (syscall_fn_t)(void *)ksu_direct_execveat;
    case __NR_newfstatat:
        return (syscall_fn_t)(void *)ksu_direct_newfstatat;
    case __NR_faccessat:
        return (syscall_fn_t)(void *)ksu_direct_faccessat;
    case __NR_reboot:
        return (syscall_fn_t)(void *)ksu_direct_reboot;
    default:
        return NULL;
    }
}

int ksu_register_syscall_hook(int nr, ksu_syscall_hook_fn fn)
{
    syscall_fn_t wrapper;

    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;
    wrapper = ksu_direct_wrapper_for(nr);
    if (!wrapper) {
        pr_err("no direct wrapper for syscall %d\n", nr);
        return -EOPNOTSUPP;
    }
    if (!ksu_live_syscall_table)
        return -ENOENT;
    if (READ_ONCE(syscall_hooks[nr])) {
        pr_warn("syscall hook for nr=%d already registered, skip\n", nr);
        return -EEXIST;
    }
    WRITE_ONCE(syscall_hooks[nr], fn);
    ksu_syscall_table_hook(nr, wrapper, NULL);
    if (READ_ONCE(ksu_live_syscall_table[nr]) != wrapper) {
        WRITE_ONCE(syscall_hooks[nr], NULL);
        pr_err("failed to install direct syscall hook for nr=%d\n", nr);
        return -EIO;
    }
#ifdef CONFIG_COMPAT
    /* 32-bit Android processes use compat_sys_call_table and different NRs.
     * Install the same wrapper at the compat number; handlers receive the
     * 64-bit logical NR so sucompat does not need a second implementation. */
    if (ksu_live_compat_syscall_table && ksu_k7x_compat_nr(nr) != nr) {
        int cnr = ksu_k7x_compat_nr(nr);
        if (patch_syscall_table_ex(ksu_live_compat_syscall_table, cnr,
                                   wrapper, "compat"))
            pr_warn("compat hook nr=%d failed (32-bit path unavailable)\n", cnr);
        else
            pr_info("registered compat syscall %d for logical nr=%d\n", cnr, nr);
    }
#endif
    pr_info("registered direct syscall hook for nr=%d\n", nr);
    return 0;
}

// Restore the original live entry, then stop routing this nr.
void ksu_unregister_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return;
    if (ksu_direct_wrapper_for(nr)) {
        ksu_syscall_table_unhook(nr);
#ifdef CONFIG_COMPAT
        if (ksu_live_compat_syscall_table && ksu_k7x_compat_nr(nr) != nr) {
            int cnr = ksu_k7x_compat_nr(nr);
            syscall_fn_t orig = ksu_orig_compat_syscall_table[cnr];
            if (patch_syscall_table_ex(ksu_live_compat_syscall_table, cnr,
                                       orig, "compat-restore"))
                pr_err("restore compat syscall %d failed\n", cnr);
        }
#endif
    }
    WRITE_ONCE(syscall_hooks[nr], NULL);
    pr_info("unregistered syscall hook for nr=%d\n", nr);
}

bool ksu_has_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return false;
    return READ_ONCE(syscall_hooks[nr]) != NULL;
}

static bool ksu_syscall_table_sane(void)
{
    unsigned long text_start, text_end;
    int i, valid = 0;

    if (!s15_kbase_valid() || !ksu_live_syscall_table)
        return false;
    text_start = ksu_s15_kbase;
    text_end = text_start + 0x04000000UL; /* F20 kernel Image < 64 MiB */

    for (i = 0; i < KSU_S15_NR_SYSCALLS; i++) {
        unsigned long fn = (unsigned long)READ_ONCE(ksu_live_syscall_table[i]);
        if (fn >= text_start && fn < text_end)
            valid++;
    }
    pr_info("syscall table sanity: %d/%d entries in kernel image range\n",
            valid, KSU_S15_NR_SYSCALLS);
    return valid >= (KSU_S15_NR_SYSCALLS * 3 / 4);
}

bool ksu_syscall_hook_ready(void)
{
    return ksu_syscall_table != NULL && ksu_live_syscall_table != NULL;
}

void __init ksu_syscall_hook_init(void)
{
    int i;

    memset(syscall_hooks, 0, sizeof(syscall_hooks));

    ksu_live_syscall_table = (syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("sys_call_table");
    pr_info("sys_call_table(live)=0x%lx\n", (unsigned long)ksu_live_syscall_table);

    if (!ksu_live_syscall_table || !ksu_syscall_table_sane()) {
        pr_err("refusing to initialise hooks: sys_call_table address/contents invalid\n");
        ksu_live_syscall_table = NULL;
        return;
    }

    for (i = 0; i < KSU_S15_NR_SYSCALLS; i++)
        ksu_orig_syscall_table[i] = READ_ONCE(ksu_live_syscall_table[i]);
    ksu_syscall_table = ksu_orig_syscall_table;
#ifdef CONFIG_COMPAT
    ksu_live_compat_syscall_table =
        (syscall_fn_t *)s15_runtime_addr("compat_sys_call_table");
    if (ksu_live_compat_syscall_table) {
        for (i = 0; i < KSU_S15_NR_SYSCALLS; i++)
            ksu_orig_compat_syscall_table[i] =
                READ_ONCE(ksu_live_compat_syscall_table[i]);
        ksu_compat_syscall_table = ksu_orig_compat_syscall_table;
        pr_info("compat syscall table=0x%lx shadow ready\n",
                (unsigned long)ksu_live_compat_syscall_table);
    } else {
        pr_warn("compat syscall table unresolved; 32-bit su hooks disabled\n");
    }
#endif
    pr_info("syscall shadow table ready (%d entries, io_setup=%ps)\n",
            KSU_S15_NR_SYSCALLS, (void *)ksu_orig_syscall_table[0]);
}

void __exit ksu_syscall_hook_exit(void)
{
    int i;

    if (!ksu_syscall_table)
        goto clear_state;

    // First, restore all patched syscall table entries while the dispatcher
    // and hook table are still intact, so in-flight syscalls see valid state.
    mutex_lock(&hooked_entries_lock);
    for (i = 0; i < hooked_count; i++) {
        int nr = hooked_entries[i].nr;
        syscall_fn_t orig = hooked_entries[i].orig;

        pr_info("restore syscall %d to 0x%lx\n", nr, (unsigned long)orig);
        if (ksu_patch_text(&ksu_live_syscall_table[nr], &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
            pr_err("restore syscall %d failed\n", nr);
        }
    }
    hooked_count = 0;
    mutex_unlock(&hooked_entries_lock);

clear_state:
    // Now that the syscall table is restored, clear internal state.
    // At this point the tracepoint is already unregistered and synchronized
    // (done by ksu_syscall_hook_manager_exit before calling us), so no new
    // dispatches will occur.
    memset(syscall_hooks, 0, sizeof(syscall_hooks));
    ksu_dispatcher_nr = -1;

    pr_info("all syscall hooks restored\n");
}

#endif /* __aarch64__ */
