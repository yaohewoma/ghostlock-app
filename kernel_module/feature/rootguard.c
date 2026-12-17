/* SPDX-License-Identifier: GPL-2.0 */
/*
 * K7x F20 OPLUS rootguard narrow bypass.
 *
 * oplus_root_check() is called from el0_svc instead of the raw table load.
 * It saves uid/euid/fsuid, invokes the real syscall, then compares them and
 * calls oplus_root_check_succ()/oplus_root_reboot() on a mismatch.
 *
 * F20 layout (verified from f20_vmlinux.elf):
 *   base+0x004c8c  ldr x15,[x16,#0x7d8]  (current->cred)
 *   base+0x004ce0  b.ne +0x28            -> mismatch/reboot path
 *   ...
 *   base+0x004cfc  mov x30,x21           (normal return)
 *   base+0x004d00  mov x0,x22            (syscall return value)
 *   base+0x004d04  ret
 *
 * Replace only the first mismatch branch with an unconditional branch to
 * the normal-return block.  The syscall itself, register state and return
 * value are untouched.  We verify the symbol address and the original
 * instruction before writing, and restore it on module exit.
 */
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/version.h>

#include "klog.h"
#include "infra/s15_addr.h"
#include "hook/patch_memory.h"
#include "rootguard.h"

#if defined(__aarch64__) && LINUX_VERSION_CODE < KERNEL_VERSION(4, 19, 0)

#define K7X_ROOTGUARD_OFF          0x00004C84UL
#define K7X_ROOTGUARD_REAL_BRANCH  0x00004CE0UL
#define K7X_ROOTGUARD_EUID_BRANCH  0x00004CECUL
#define K7X_ROOTGUARD_FSUID_BRANCH 0x00004CF8UL
#define K7X_ROOTGUARD_MISMATCH_OFF 0x00004D08UL
#define K7X_ROOTGUARD_RET_OFF      0x00004CFCUL

/* b 0x...84cfc from 0x...84d08: imm26=-3 -> 0x17fffffd.
 * All three uid mismatch branches converge at 0x4d08.  Patching that single
 * instruction covers real/effective/fs uid changes; patching only the first
 * branch would leave euid/fsuid reboots active. */
#define K7X_BYPASS_INSN 0x17fffffdU
#define K7X_ORIG_MISMATCH 0xf102575fU /* cmp x26,#0x95 */

static u32 *rootguard_branch;
static u32 rootguard_orig;
static bool rootguard_patched;

static int read_insn(unsigned long addr, u32 *out)
{
    if (!addr || !s15_kbase_valid())
        return -ENOENT;
    /* The address comes from kallsyms or the verified F20 offset. */
    *out = READ_ONCE(*(const u32 *)addr);
    return 0;
}

int ksu_k7x_rootguard_init(void)
{
    unsigned long fn, branch, retaddr;
    u32 first = 0, orig = 0, b_real = 0, b_euid = 0, b_fsuid = 0;
    int ret;

    if (!s15_kbase_valid()) {
        pr_err("k7x rootguard: kbase invalid; refusing blind patch\n");
        return -ENOENT;
    }
    /* Use the exact F20 body address.  kallsyms may return either the body
     * or its .cfi_jt alias for other lookups; the instruction signature is
     * the real safety gate here. */
    fn = ksu_s15_kbase + K7X_ROOTGUARD_OFF;

    branch = fn + (K7X_ROOTGUARD_MISMATCH_OFF - K7X_ROOTGUARD_OFF);
    retaddr = fn + (K7X_ROOTGUARD_RET_OFF - K7X_ROOTGUARD_OFF);
    if (read_insn(fn, &first) || read_insn(branch, &orig) ||
        read_insn(fn + (K7X_ROOTGUARD_REAL_BRANCH - K7X_ROOTGUARD_OFF), &b_real) ||
        read_insn(fn + (K7X_ROOTGUARD_EUID_BRANCH - K7X_ROOTGUARD_OFF), &b_euid) ||
        read_insn(fn + (K7X_ROOTGUARD_FSUID_BRANCH - K7X_ROOTGUARD_OFF), &b_fsuid))
        return -EFAULT;
    if (first != 0xaa1e03f5U || orig != K7X_ORIG_MISMATCH ||
        b_real != 0x54000141U || b_euid != 0x540000e1U || b_fsuid != 0x54000081U) {
        pr_err("k7x rootguard: signature mismatch first=%08x entry=%08x "
               "branches=%08x/%08x/%08x\n", first, orig, b_real, b_euid, b_fsuid);
        return -EILSEQ;
    }
    if (retaddr + 12 != branch)
        return -EINVAL;

    rootguard_branch = (u32 *)branch;
    rootguard_orig = orig;
    {
        u32 bypass = K7X_BYPASS_INSN;
        ret = ksu_patch_text(rootguard_branch, &bypass, sizeof(bypass),
                             KSU_PATCH_TEXT_FLUSH_ICACHE);
    }
    if (ret) {
        pr_err("k7x rootguard: patch failed %d; sucompat must stay disabled\n", ret);
        rootguard_branch = NULL;
        return ret;
    }
    if (READ_ONCE(*rootguard_branch) != K7X_BYPASS_INSN) {
        pr_err("k7x rootguard: patch did not stick (RO alias?)\n");
        rootguard_branch = NULL;
        return -EIO;
    }
    rootguard_patched = true;
    pr_info("k7x rootguard: mismatch branch bypassed at 0x%lx\n", branch);
    return 0;
}

void ksu_k7x_rootguard_exit(void)
{
    if (!rootguard_patched || !rootguard_branch)
        return;
    if (ksu_patch_text(rootguard_branch, &rootguard_orig, sizeof(rootguard_orig),
                       KSU_PATCH_TEXT_FLUSH_ICACHE))
        pr_err("k7x rootguard: failed to restore original branch\n");
    else
        pr_info("k7x rootguard: original branch restored\n");
    rootguard_patched = false;
    rootguard_branch = NULL;
}

#else
int ksu_k7x_rootguard_init(void) { return 0; }
void ksu_k7x_rootguard_exit(void) {}
#endif
