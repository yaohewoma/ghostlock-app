#ifndef __KSU_H_SELINUX
#define __KSU_H_SELINUX

#include <linux/types.h>
#include <linux/version.h>
#include <linux/cred.h>

#define KERNEL_SU_DOMAIN "ksu"
#define KERNEL_SU_FILE "ksu_file"

/* K7x F20: stock policy has no "ksu" type.  Safe mode keeps the already
 * existing "kernel" domain and marks it permissive; full mode creates the
 * ksu/ksu_file types and injects the complete rule set. */
#define K7X_KERNEL_CONTEXT "u:r:kernel:s0"
#define K7X_KSU_CONTEXT "u:r:" KERNEL_SU_DOMAIN ":s0"
extern int ksu_k7x_policy_mode; /* 0=safe(kernel permissive), 1=full */
extern const char *ksu_k7x_active_context;

#define KERNEL_SU_CONTEXT ksu_k7x_active_context
#define KSU_FILE_CONTEXT "u:object_r:" KERNEL_SU_FILE ":s0"
#define ZYGOTE_CONTEXT "u:r:zygote:s0"
#define INIT_CONTEXT "u:r:init:s0"
#define ADBD_CONTEXT "u:r:adbd:s0"

void setup_selinux(const char *, struct cred *);
struct selinux_state *ksu_k7x_selinux_state(void);

/* selinux/inode.c is not built on K7x 4.14 (BTF-based, 5.13+ API).
 * Callers must tolerate NULL results — 4.14 paths are version-guarded. */
struct inode;
struct inode_security_struct;
struct super_block;
struct superblock_security_struct;
#ifdef __KSU_NO_SELINUX_INODE__
static inline struct inode_security_struct *ksu_selinux_inode(const struct inode *inode) { return NULL; }
static inline struct superblock_security_struct *ksu_selinux_superblock(const struct super_block *sb) { return NULL; }
static inline int ksu_selinux_inode_init(void) { return 0; }
static inline int ksu_selinux_superblock_init(void) { return 0; }
#else
struct inode_security_struct *ksu_selinux_inode(const struct inode *inode);
struct superblock_security_struct *ksu_selinux_superblock(const struct super_block *sb);
int ksu_selinux_inode_init(void);
int ksu_selinux_superblock_init(void);
#endif

void setenforce(bool);

bool getenforce();

void cache_sid(void);

bool is_task_ksu_domain(const struct cred *cred);

bool is_ksu_domain();

bool is_zygote(const struct cred *cred);

bool is_init(const struct cred *cred);

bool is_adbd(const struct cred *cred);

void apply_kernelsu_rules();

int handle_sepolicy(void __user *user_data, u64 data_len);

void setup_ksu_cred();

void escape_to_root_for_adb_root();

extern u32 ksu_file_sid;

#endif
