#ifndef __KSU_K7X_ROOTGUARD_H
#define __KSU_K7X_ROOTGUARD_H

/*
 * OPPO rootguard compares real/fs/saved uids around every non-exempt
 * syscall and reboots on a change.  KSU's sucompat intentionally changes
 * credentials across execve, so the check must be neutralised before the
 * direct syscall hooks become active.
 *
 * Returns 0 when there is no rootguard or the bypass was installed.
 * Returns a negative errno when a known-looking rootguard could not be
 * recognised/patched; the caller should then refuse to enable sucompat.
 */
int ksu_k7x_rootguard_init(void);
void ksu_k7x_rootguard_exit(void);

#endif
