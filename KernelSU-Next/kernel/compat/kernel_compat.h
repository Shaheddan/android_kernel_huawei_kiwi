#ifndef __KSU_H_KERNEL_COMPAT
#define __KSU_H_KERNEL_COMPAT

#include <linux/fs.h>
#include <linux/version.h>
#include <linux/task_work.h>
#include "ss/policydb.h"
#include "linux/key.h"

/*
 * Adapt to Huawei HISI kernel without affecting other kernels ,
 * Huawei Hisi Kernel EBITMAP Enable or Disable Flag ,
 * From ss/ebitmap.h
 */
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 9, 0)) &&                         \
		(LINUX_VERSION_CODE < KERNEL_VERSION(4, 10, 0)) ||             \
	(LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)) &&                    \
		(LINUX_VERSION_CODE < KERNEL_VERSION(4, 15, 0))
#ifdef HISI_SELINUX_EBITMAP_RO
#define CONFIG_IS_HW_HISI
#endif
#endif

// Checks for UH, KDP and RKP
#ifdef SAMSUNG_UH_DRIVER_EXIST
#if defined(CONFIG_UH) || defined(CONFIG_KDP) || defined(CONFIG_RKP)
#error "CONFIG_UH, CONFIG_KDP and CONFIG_RKP is enabled! Please disable or remove it before compile a kernel with KernelSU!"
#endif
#endif

extern struct file *ksu_filp_open_compat(const char *filename, int flags,
					 umode_t mode);
extern ssize_t ksu_kernel_read_compat(struct file *p, void *buf, size_t count,
				      loff_t *pos);
extern ssize_t ksu_kernel_write_compat(struct file *p, const void *buf,
				       size_t count, loff_t *pos);

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 10, 0) ||                           \
	defined(CONFIG_IS_HW_HISI) || defined(CONFIG_KSU_ALLOWLIST_WORKAROUND)
extern struct key *init_session_keyring;
#endif

extern long ksu_copy_from_user_nofault(void *dst, const void __user *src, size_t size);
/*
 * ksu_copy_from_user_retry
 * try nofault copy first, if it fails, try with plain
 * paramters are the same as copy_from_user
 * 0 = success
 */
static inline long ksu_copy_from_user_retry(void *to, 
		const void __user *from, unsigned long count)
{
	long ret = ksu_copy_from_user_nofault(to, from, count);
	if (likely(!ret))
		return ret;

	// we faulted! fallback to slow path
	return copy_from_user(to, from, count);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
extern void *ksu_compat_kvrealloc(const void *p, size_t oldsize, size_t newsize,
				  gfp_t flags);
#endif


#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 12, 0)
static inline void *ksu_kvmalloc(size_t size, gfp_t flags)
{
	void *buf = kmalloc(size, flags);
	if (!buf)
		buf = vmalloc(size);
	
	return buf;
}

static inline void ksu_kvfree(const void *buf)
{
	if (is_vmalloc_addr(buf))
		vfree(buf);
	else
		kfree(buf);
}
#define kvmalloc ksu_kvmalloc
#define kvfree ksu_kvfree
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 18, 0)
/*
 * kvcalloc() was added in v4.18; provide a zeroing fallback for
 * older kernels (4.9/4.14). kzalloc is sufficient for the small
 * counts used by the symbol-lookup supercall and policydb copies.
 */
#define kvcalloc(n, size, flags) kzalloc((n) * (size), flags)
#endif

// https://elixir.bootlin.com/linux/v4.14.222/source/lib/string.c#L282
static inline ssize_t __strscpy_pad(char *dest, const char *src, size_t count)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 222)
    return strscpy_pad(dest, src, count);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4, 3, 0)
    ssize_t res = strscpy(dest, src, count);
    if (res >= 0 && (size_t)res < count) {
        memset(dest + res, 0, count - res);
    }
    return res;
#else
    if (count == 0)
        return -E2BIG;

    memcpy(dest, src, count);
    dest[count - 1] = '\0';
    return strlen(dest);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
#define ksu_access_ok(addr, size) access_ok(addr, size)
#else
#define ksu_access_ok(addr, size) access_ok(VERIFY_READ, addr, size)
#endif

#ifndef KSU_OPTIONAL_STRNCPY
extern long strncpy_from_user_nofault(char *dst, const void __user *unsafe_addr,
				   long count);
#endif // #ifndef KSU_OPTIONAL_STRNCPY

/*
 * 3.10 (Honor 5X): helpers that came after it. Plain versions with the same
 * behaviour as the upstream ones.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 19, 0)
#include <linux/dcache.h>
static inline bool d_is_reg(const struct dentry *dentry)
{
	return dentry->d_inode && S_ISREG(dentry->d_inode->i_mode);
}

static inline bool d_is_dir(const struct dentry *dentry)
{
	return dentry->d_inode && S_ISDIR(dentry->d_inode->i_mode);
}
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 12, 0)
static inline char *ksu_strchrnul(const char *s, int c)
{
	while (*s && *s != (char)c)
		s++;
	return (char *)s;
}
#define strchrnul ksu_strchrnul
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 3, 0)
/* strscpy(): copy with a NUL, -E2BIG when it had to cut the string */
static inline ssize_t ksu_strscpy(char *dest, const char *src, size_t count)
{
	size_t len;

	if (count == 0)
		return -E2BIG;
	len = strnlen(src, count);
	if (len == count) {
		memcpy(dest, src, count - 1);
		dest[count - 1] = '\0';
		return -E2BIG;
	}
	memcpy(dest, src, len + 1);
	return len;
}
#define strscpy ksu_strscpy
#endif

#ifndef ALIGN_DOWN
#define ALIGN_DOWN(x, a) ALIGN((x) - ((a) - 1), (a))
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 15, 0)
/* set_groups() still sorts the list itself here */
#define groups_sort(group_info) do { } while (0)
#endif

#ifndef replace_fops
#define replace_fops(f, fops)						\
	do {								\
		struct file *__file = (f);				\
		fops_put(__file->f_op);					\
		BUG_ON(!(__file->f_op = (fops)));			\
	} while (0)
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 17, 0)
#include <linux/ktime.h>
#include <linux/hrtimer.h>
#ifndef ktime_get_ns
#define ktime_get_ns() ktime_to_ns(ktime_get())
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 6, 0)
#include <linux/compat.h>
#ifdef CONFIG_COMPAT
#define in_compat_syscall() is_compat_task()
#else
#define in_compat_syscall() false
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 12, 0)
#include <linux/sched.h>
#include <linux/pid_namespace.h>
/* parent's tgid as seen from the initial pid namespace */
static inline pid_t ksu_task_ppid_nr(const struct task_struct *tsk)
{
	pid_t pid = 0;

	rcu_read_lock();
	if (pid_alive((struct task_struct *)tsk))
		pid = task_tgid_nr_ns(rcu_dereference(tsk->real_parent),
				      &init_pid_ns);
	rcu_read_unlock();
	return pid;
}
#define task_ppid_nr ksu_task_ppid_nr
#endif

/* 3.10: arm64 has no tagged addresses yet */
#ifndef untagged_addr
#define untagged_addr(addr) (addr)
#endif

// Linux >= 5.7
// task_work_add (struct, struct, enum)
// Linux pre-5.7
// task_work_add (struct, struct, bool)
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 7, 0)
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
#endif

#endif // #ifndef __KSU_H_KERNEL_COMPAT
