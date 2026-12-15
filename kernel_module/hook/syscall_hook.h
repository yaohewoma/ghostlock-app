#ifndef __KSU_H_KSU_SYSCALL_HOOK
#define __KSU_H_KSU_SYSCALL_HOOK
#include <asm/syscall.h>
#include <linux/version.h>

#if defined(__x86_64__)
typedef sys_call_ptr_t syscall_fn_t;
#elif defined(__riscv)
typedef long (*syscall_fn_t)(const struct pt_regs *);
#elif defined(__aarch64__) && LINUX_VERSION_CODE < KERNEL_VERSION(4, 19, 0)
/* arm64 4.14 does not provide syscall_fn_t in asm/syscall.h */
typedef long (*syscall_fn_t)(const struct pt_regs *);
#endif

extern syscall_fn_t *ksu_syscall_table;
#ifdef __aarch64__
extern syscall_fn_t *ksu_compat_syscall_table;
#endif

/* F20 4.14 arm64 sys_call_table entries are the legacy direct-argument
 * sys_* functions (x0..x5), NOT the pt_regs-only __arm64_sys_* wrappers used
 * by 4.19+.  All KSU protocol code keeps using struct pt_regs, so route every
 * original-call through this accessor. */
#if defined(__aarch64__) && LINUX_VERSION_CODE < KERNEL_VERSION(4, 19, 0)
long __nocfi ksu_k7x_invoke_legacy_syscall(syscall_fn_t fn,
                                           const struct pt_regs *regs);
long __nocfi ksu_k7x_invoke_syscall_nr(int nr, const struct pt_regs *regs);
#define ksu_syscall_orig_nr(nr, regs) \
    ksu_k7x_invoke_syscall_nr((nr), (regs))
#define ksu_syscall_orig_fn(fn, regs) \
    ksu_k7x_invoke_legacy_syscall((fn), (regs))
#else
#define ksu_syscall_orig_nr(nr, regs) (ksu_syscall_table[(nr)](regs))
#define ksu_syscall_orig_fn(fn, regs) ((fn)(regs))
#endif

// Dispatcher slot number in syscall table
extern int ksu_dispatcher_nr;

// Syscall hook handler type.
// orig_nr: the original syscall number before redirection
// regs: the original pt_regs from userspace
// Handler is responsible for calling ksu_syscall_table[orig_nr](regs) if needed.
typedef long (*ksu_syscall_hook_fn)(int orig_nr, const struct pt_regs *regs);

// --- Dispatcher-based hook API (register/unregister) ---
// Register a handler into the dispatcher's routing table for syscall @nr.
// When a marked process invokes syscall @nr, the sys_enter tracepoint redirects
// it to the unified dispatcher, which looks up @fn by @nr and calls it.
// Does NOT modify the syscall table itself — the dispatcher slot is shared.
// Returns 0 on success, -EEXIST if already registered, -EINVAL if nr invalid.
int ksu_register_syscall_hook(int nr, ksu_syscall_hook_fn fn);

// Remove a handler from the dispatcher's routing table for syscall @nr.
// The syscall table is not touched — only the dispatcher stops routing @nr.
void ksu_unregister_syscall_hook(int nr);

// Check if a handler is registered in the dispatcher for syscall @nr.
bool ksu_has_syscall_hook(int nr);

// --- Direct syscall table patching API (hook/unhook) ---
// Directly overwrite syscall_table[@nr] with @fn using fixmap + stop_machine.
// Saves the original handler to *@old (if non-NULL) and records the entry
// for restoration at module exit. Use this for boot-time hooks that replace
// a real syscall entry (e.g. ksud hooking __NR_execve/__NR_read/__NR_fstat).
void ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old);

// Restore syscall_table[@nr] to its original value recorded by
// ksu_syscall_table_hook(), and remove the entry from the tracking list.
// Use this to cleanly undo a direct hook when it is no longer needed
// (e.g. ksud unhooking __NR_read after init.rc injection is done).
void ksu_syscall_table_unhook(int nr);

void ksu_syscall_hook_init(void);
void ksu_syscall_hook_exit(void);

#ifdef __aarch64__
bool ksu_syscall_hook_ready(void);
#else
static inline bool ksu_syscall_hook_ready(void) { return true; }
#endif

#endif
