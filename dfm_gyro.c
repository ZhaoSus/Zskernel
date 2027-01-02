/*
 * dfm private gyro injection.
 *
 * This is an dfm-only feature. It deliberately does not touch the
 * enenkernel 'D' ioctl ABI; control uses a private 'D' ioctl on the already
 * installed driver fd. The sensor rewrite is installed lazily on first use so
 * module load stays as small as the known-good build.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/socket.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/spinlock.h>
#include <linux/capability.h>
#include <linux/version.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <linux/jiffies.h>
#include <linux/string.h>
#include <linux/path.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <asm/ptrace.h>

#include "dfm_gyro.h"
#include "compat.h"
#include "mem.h"

#define DFM_GYRO_EVENT_SIZE	0x68u
/* HAL sensors_event_t.version must be sizeof(sensors_event_t), not 1. */
#define DFM_GYRO_EVENT_VERSION	0x68u
#define DFM_GYRO_TYPE_HAL	0x08u
#define DFM_GYRO_DATA_OFF	0x18u
#define DFM_GYRO_TYPE_CAL	4
#define DFM_GYRO_TYPE_UNCAL	16
#define DFM_GYRO_IOV_MAX	16u
#define DFM_GYRO_MAXACTIVE	256

/* nofault helpers are not exported by all GKI kernels; resolve via compat. */
static long dfm_gyro_copy_from_user(void *dst, const void __user *src,
				    size_t size)
{
	if (!dfm_copy_from_user_nofault)
		return -EOPNOTSUPP;
	return dfm_copy_from_user_nofault(dst, src, size);
}

static long dfm_gyro_copy_to_user(void __user *dst, const void *src,
				  size_t size)
{
	if (!dfm_copy_to_user_nofault)
		return -EOPNOTSUPP;
	return dfm_copy_to_user_nofault(dst, src, size);
}

struct dfm_gyro_ctx {
	bool flat;
	pid_t tgid;
	void __user *buf;
	unsigned long len;
	struct iovec __user *iov;
	unsigned int iovlen;
};

static struct mutex state_mutex;
static bool dfm_gyro_registered;
static bool dfm_gyro_enabled;
static pid_t dfm_gyro_tgid;
/* Reference to the task selected by SET.  Numeric tgids are recycled; pointer
 * identity against this held task (the ref prevents task_struct reuse) keeps
 * the kretprobe from rewriting a different process that later gets the pid. */
static struct task_struct *dfm_gyro_target_task;

static bool dfm_gyro_target_alive(const struct task_struct *task)
{
	if (!task)
		return false;
	return pid_alive(task) &&
	       !(READ_ONCE(task->flags) & PF_EXITING) &&
	       !READ_ONCE(task->exit_state);
}

static bool dfm_gyro_target_is_current(void)
{
	struct task_struct *target = READ_ONCE(dfm_gyro_target_task);

	return target && current->group_leader == target;
}
static u32 dfm_gyro_x_bits;
static u32 dfm_gyro_y_bits;
static atomic64_t dfm_gyro_processed = ATOMIC64_INIT(0);
static atomic64_t dfm_gyro_rewritten = ATOMIC64_INIT(0);
static atomic64_t dfm_gyro_entries = ATOMIC64_INIT(0);
static u32 dfm_gyro_samples[8][3];
static u32 dfm_gyro_sample_count;

/*
 * Both the syscall return path and the direct-ring scanner inject the same
 * aim point, but they run at different times.  Anti-cheat pairs sensor
 * events by timestamp (+0x10) and compares the two views, so an event must
 * carry one stable x/y pair in both.  The first path to see a timestamp
 * chooses the bits; the other path reuses them even if SET has since moved
 * the aim point.  The table covers more than the direct ring can hold.
 */
#define DFM_GYRO_TRACK_MAX 2048u
struct dfm_gyro_tracked_value {
	u64 timestamp;
	u32 x_bits;
	u32 y_bits;
};
static struct dfm_gyro_tracked_value
	dfm_gyro_tracked[DFM_GYRO_TRACK_MAX];
static unsigned int dfm_gyro_track_count;
static unsigned int dfm_gyro_track_next;
static DEFINE_SPINLOCK(dfm_gyro_track_lock);

static void dfm_gyro_resolve_value(u64 timestamp, u32 *x, u32 *y)
{
	unsigned int i, idx;
	u32 x_cur, y_cur;

	spin_lock(&dfm_gyro_track_lock);
	for (i = 0; i < dfm_gyro_track_count; i++) {
		idx = (dfm_gyro_track_next + DFM_GYRO_TRACK_MAX - 1 - i) %
		      DFM_GYRO_TRACK_MAX;
		if (dfm_gyro_tracked[idx].timestamp == timestamp) {
			*x = dfm_gyro_tracked[idx].x_bits;
			*y = dfm_gyro_tracked[idx].y_bits;
			spin_unlock(&dfm_gyro_track_lock);
			return;
		}
	}
	x_cur = READ_ONCE(dfm_gyro_x_bits);
	y_cur = READ_ONCE(dfm_gyro_y_bits);
	idx = dfm_gyro_track_next;
	dfm_gyro_tracked[idx].timestamp = timestamp;
	dfm_gyro_tracked[idx].x_bits = x_cur;
	dfm_gyro_tracked[idx].y_bits = y_cur;
	dfm_gyro_track_next = (idx + 1) % DFM_GYRO_TRACK_MAX;
	if (dfm_gyro_track_count < DFM_GYRO_TRACK_MAX)
		dfm_gyro_track_count++;
	*x = x_cur;
	*y = y_cur;
	spin_unlock(&dfm_gyro_track_lock);
}

/*
 * Delta Force and several Tencent FPS builds use SensorDirectChannel: the HAL
 * writes sensors_event_t records straight into a shared mapping of the game
 * process, bypassing read/recvmsg.  The kretprobe path above cannot see that
 * traffic.  Direct mode locates the queue in the target's pinned address space
 * and rewrites +0x18/+0x1c in every gyroscope record.  It runs alongside the
 * kretprobe path: anti-cheat compares the syscall-visible samples with the
 * shared ring, so both views must carry the same x/y values.  The scanner is
 * started only by the private D48 ioctl; module load is unaffected.
 */
#define DFM_GYRO_DIRECT_MAX_RANGES	32
#define DFM_GYRO_DIRECT_MAX_TRACKED	8
#define DFM_GYRO_DIRECT_MAX_BYTES	(256u * 1024u)
#define DFM_GYRO_DIRECT_INTERVAL_MS	8
#define DFM_GYRO_DIRECT_IDLE_MS		24
#define DFM_GYRO_DIRECT_DISCOVER_MS	100
#define DFM_GYRO_DIRECT_RESCAN_MS	1000
#define DFM_GYRO_DIRECT_DROP_FAILS	16
#define DFM_GYRO_FALLBACK_RETRY_MS	2000u

struct dfm_gyro_direct_range {
	unsigned long start;
	unsigned long len;
	unsigned long base_off;
	u64 last_ts;
	unsigned int fail_streak;
};

static struct task_struct *dfm_gyro_direct_task;
/* Keep the selected address space alive even after the task execs or exits.
 * All direct reads/writes use this pinned mm, never a numeric pid lookup. */
static struct mm_struct *dfm_gyro_direct_mm;
static void *dfm_gyro_direct_buf;
static bool dfm_gyro_direct_active;
static struct delayed_work dfm_gyro_direct_work;
static atomic64_t dfm_gyro_direct_writes = ATOMIC64_INIT(0);
static atomic64_t dfm_gyro_direct_events = ATOMIC64_INIT(0);
/* A game can map the same ring more than once (read-only consumer view and
 * writable HAL view) and can create the channel after SET.  Track every
 * candidate that already decodes as gyroscope records; max eight mappings. */
static struct dfm_gyro_direct_range
	dfm_gyro_direct_ranges[DFM_GYRO_DIRECT_MAX_TRACKED];
static unsigned int dfm_gyro_direct_nr_ranges;
static unsigned long dfm_gyro_direct_next_enum;
static struct delayed_work dfm_gyro_fallback_work;

static void dfm_gyro_direct_work_fn(struct work_struct *work);
static void dfm_gyro_direct_release_resources(void);
static void dfm_gyro_fallback_work_fn(struct work_struct *work);

static struct kretprobe dfm_gyro_probes[3];

static int dfm_gyro_entry_0(struct kretprobe_instance *ri, struct pt_regs *regs);
static int dfm_gyro_entry_1(struct kretprobe_instance *ri, struct pt_regs *regs);
static int dfm_gyro_entry_2(struct kretprobe_instance *ri, struct pt_regs *regs);

struct dfm_gyro_candidate {
	const char *name;
	bool flat;
	kretprobe_handler_t entry;
	u8 buf_reg;
	u8 len_reg;
};

static const struct dfm_gyro_candidate dfm_gyro_candidates[] = {
	/* __arm64_sys_recvmsg(fd, msg, flags): x0 is the wrapper's pt_regs
	 * pointer, so the user arguments are x1=msg, x2=flags.  The non-flat
	 * path must read the msghdr from x1, not x2. */
	{ "__arm64_sys_recvmsg",  false, dfm_gyro_entry_0, 1, 0 },
	/* __arm64_sys_recvfrom(fd, buf, len, flags, addr, addrlen): x1/x2. */
	{ "__arm64_sys_recvfrom", true,  dfm_gyro_entry_1, 1, 2 },
	/* __arm64_sys_read(fd, buf, count): x1/x2. */
	{ "__arm64_sys_read",     true,  dfm_gyro_entry_2, 1, 2 },
};

static bool dfm_gyro_probe_live[ARRAY_SIZE(dfm_gyro_candidates)];

static bool dfm_gyro_direct_path(struct vm_area_struct *vma)
{
	const struct dentry *dentry;
	const struct inode *inode;
	const char *name;
	const char *parent = NULL;

	if (!vma->vm_file)
		return false;
	/* ASharedMemory_create()/ashmem/memfd queues live in tmpfs.  The
	 * mapping name is chosen by the app (MRPCS uses "MrpcsSensorDirect"),
	 * so do not depend on it containing "ashmem" or "memfd". */
	inode = file_inode(vma->vm_file);
	if (inode && inode->i_sb && inode->i_sb->s_magic == TMPFS_MAGIC)
		return true;
	dentry = vma->vm_file->f_path.dentry;
	if (!dentry || !dentry->d_name.name)
		return false;
	name = dentry->d_name.name;
	if (dentry->d_parent)
		parent = dentry->d_parent->d_name.name;
	if (strstr(name, "ashmem") || strstr(name, "memfd") ||
	    strstr(name, "dmabuf") || strstr(name, "gralloc") ||
	    strstr(name, "dma_heap") || strstr(name, "AHardwareBuffer"))
		return true;
	/* /dev/dma_heap/system and similar: the dentry basename is "system",
	 * the parent directory is what identifies the dma-heap mapping. */
	return parent && (strstr(parent, "dma_heap") ||
			  strstr(parent, "dmabuf") ||
			  strstr(parent, "gralloc"));
}

static struct task_struct *dfm_gyro_direct_get_task(pid_t tgid)
{
	struct task_struct *task;
	struct pid *pid;

	rcu_read_lock();
	pid = find_vpid(tgid);
	task = pid ? pid_task(pid, PIDTYPE_PID) : NULL;
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	return task;
}

static bool dfm_gyro_event_at(const void *buf, unsigned long len,
			      unsigned long off, u64 *timestamp)
{
	u32 sensor, type;
	u64 ts;

	if (off + DFM_GYRO_EVENT_SIZE > len)
		return false;
	memcpy(&sensor, (const char *)buf + off + 0x04, sizeof(sensor));
	memcpy(&type, (const char *)buf + off + 0x08, sizeof(type));
	memcpy(&ts, (const char *)buf + off + 0x10, sizeof(ts));
	if (!sensor || !ts)
		return false;
	if (type != DFM_GYRO_TYPE_CAL && type != DFM_GYRO_TYPE_UNCAL)
		return false;
	*timestamp = ts;
	return true;
}

static int dfm_gyro_range_read(struct mm_struct *mm, unsigned long start,
			       unsigned long len, void *buf)
{
	/*
	 * AHardwareBuffer/dma-buf mappings are VM_PFNMAP; GUP and the ordinary
	 * resident walker cannot copy them.  Probe the pinned mm directly via
	 * its NC alias, never via access_process_vm(task) which would follow a
	 * concurrent execve into a different address space.
	 */
	if (mem_read_mm(mm, start, buf, len) == 0)
		return 0;
	if (mem_read_gyro_mm(mm, start, buf, len) == 0)
		return 0;
	return -EFAULT;
}

static bool dfm_gyro_find_event_pair(const void *buf, unsigned long len,
				     unsigned long *base_off)
{
	unsigned long off;

	if (len < 2 * DFM_GYRO_EVENT_SIZE)
		return false;
	/* Vendor HALs do not all set sensors_event_t.version and the direct
	 * queue may start at a non-zero mapping offset.  Locate two consecutive
	 * valid records instead of trusting version. */
	for (off = 0; off + 2 * DFM_GYRO_EVENT_SIZE <= len; off += 4) {
		u64 t1, t2;

		if (!dfm_gyro_event_at(buf, len, off, &t1))
			continue;
		if (!dfm_gyro_event_at(buf, len, off + DFM_GYRO_EVENT_SIZE,
				       &t2))
			continue;
		if (t2 < t1)
			continue;
		*base_off = off;
		return true;
	}
	return false;
}

/* Newest record already present when a mapping is first discovered.  Events
 * published before injection started must keep their original values; only
 * this record and later ones are rewritten. */
static u64 dfm_gyro_latest_timestamp(const void *buf, unsigned long len,
				     unsigned long base_off)
{
	u64 latest = 0, ts;
	unsigned long off;
	unsigned int pass;

	for (pass = 0; pass < 2; pass++) {
		unsigned long from = pass ? base_off % DFM_GYRO_EVENT_SIZE :
					    base_off;
		unsigned long to = pass ? base_off : len;

		if (pass && !base_off)
			break;
		for (off = from; off + DFM_GYRO_EVENT_SIZE <= to;
		     off += DFM_GYRO_EVENT_SIZE) {
			if (dfm_gyro_event_at(buf, len, off, &ts) && ts > latest)
				latest = ts;
		}
	}
	return latest;
}

static bool dfm_gyro_range_tracked(unsigned long start)
{
	unsigned int i;

	for (i = 0; i < dfm_gyro_direct_nr_ranges; i++)
		if (dfm_gyro_direct_ranges[i].start == start)
			return true;
	return false;
}

/* Enumerate shared sensor candidates in the target and add every mapping that
 * already contains consecutive gyroscope records.  The MM is pinned, so this
 * never follows a recycled pid.  buf is the worker's reusable scan buffer. */
static void dfm_gyro_direct_collect_ranges(struct mm_struct *mm, void *buf)
{
	struct dfm_gyro_direct_range candidates[DFM_GYRO_DIRECT_MAX_RANGES];
	struct vm_area_struct *vma;
	unsigned int nr = 0;
	unsigned int i;
	unsigned long bytes;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	VMA_ITERATOR(vmi, mm, 0);
#endif

	if (!buf)
		return;
	mmap_read_lock(mm);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	for_each_vma(vmi, vma) {
		if (nr >= ARRAY_SIZE(candidates))
			break;
#else
	for (vma = mm->mmap; vma && nr < ARRAY_SIZE(candidates);
	     vma = vma->vm_next) {
#endif
		if (dfm_gyro_direct_nr_ranges >= DFM_GYRO_DIRECT_MAX_TRACKED)
			break;
		/* The app maps the direct report read-only while the HAL owns
		 * the writable side.  A read-only MAP_SHARED VMA may only keep
		 * VM_MAYSHARE, so accept either flag. */
		if (!(vma->vm_flags & (VM_SHARED | VM_MAYSHARE)) ||
		    !(vma->vm_flags & VM_READ) || (vma->vm_flags & VM_EXEC))
			continue;
		if (!dfm_gyro_direct_path(vma))
			continue;
		bytes = vma->vm_end - vma->vm_start;
		if (bytes < 2 * DFM_GYRO_EVENT_SIZE)
			continue;
		if (bytes > DFM_GYRO_DIRECT_MAX_BYTES)
			bytes = DFM_GYRO_DIRECT_MAX_BYTES;
		candidates[nr].start = vma->vm_start;
		candidates[nr].len = bytes;
		nr++;
	}
	mmap_read_unlock(mm);

	for (i = 0; i < nr; i++) {
		unsigned long base_off = 0;
		struct dfm_gyro_direct_range *slot;

		if (dfm_gyro_direct_nr_ranges >= DFM_GYRO_DIRECT_MAX_TRACKED)
			break;
		if (dfm_gyro_range_tracked(candidates[i].start))
			continue;
		if (dfm_gyro_range_read(mm, candidates[i].start,
					candidates[i].len, buf) != 0)
			continue;
		if (!dfm_gyro_find_event_pair(buf, candidates[i].len,
					      &base_off))
			continue;
		slot = &dfm_gyro_direct_ranges[dfm_gyro_direct_nr_ranges];
		memset(slot, 0, sizeof(*slot));
		slot->start = candidates[i].start;
		slot->len = candidates[i].len;
		slot->base_off = base_off;
		slot->last_ts = dfm_gyro_latest_timestamp(buf, candidates[i].len,
							 base_off);
		dfm_gyro_direct_nr_ranges++;
	}
}

static void dfm_gyro_direct_drop_range(unsigned int idx)
{
	unsigned int last = dfm_gyro_direct_nr_ranges - 1;

	if (idx < last)
		dfm_gyro_direct_ranges[idx] = dfm_gyro_direct_ranges[last];
	memset(&dfm_gyro_direct_ranges[last], 0,
	       sizeof(dfm_gyro_direct_ranges[last]));
	dfm_gyro_direct_nr_ranges = last;
}

/* Read the target queue and rewrite every gyroscope event's x/y.  Runs from a
 * workqueue; both paths operate only on the mm pinned at SET time. */
static int dfm_gyro_direct_scan_range(struct mm_struct *mm,
				      struct dfm_gyro_direct_range *slot,
				      void *buf, bool *new_event)
{
	unsigned long off;
	unsigned int pass;

	if (dfm_gyro_range_read(mm, slot->start, slot->len, buf) != 0)
		return -EOPNOTSUPP;
	/*
	 * Walk the ring in publication order: from the first record located by
	 * find_event_pair to the end of the mapping, then wrap around through
	 * the slots before it.  The wrap pass starts at base_off % 104 so it
	 * keeps the same 104-byte alignment even when the ring begins after a
	 * small header.  Without it, records written after wrap-around would
	 * never be rewritten and the direct-channel view would diverge.
	 */
	for (pass = 0; pass < 2; pass++) {
		unsigned long from = pass ? slot->base_off % DFM_GYRO_EVENT_SIZE :
					    slot->base_off;
		unsigned long to = pass ? slot->base_off : slot->len;

		if (pass && !slot->base_off)
			break;
		for (off = from; off + DFM_GYRO_EVENT_SIZE <= to;
		     off += DFM_GYRO_EVENT_SIZE) {
			u64 timestamp, xy;
			u32 x_bits, y_bits;

			if (!dfm_gyro_event_at(buf, slot->len, off,
					       &timestamp))
				continue;
			/* The queue is a ring: old events stay in the buffer.
			 * Skip records older than the newest one already handled.
			 * Rewriting an event whose timestamp equals last_ts is
			 * intentional: the HAL may still be finishing the x/y
			 * stores for the record it just published, so the next
			 * pass must be able to fix it.  resolve_value() returns
			 * the same bits the syscall path injected for this
			 * timestamp, so a repeated pass never flips them. */
			if (timestamp < slot->last_ts)
				continue;
			atomic64_inc(&dfm_gyro_direct_events);
			dfm_gyro_resolve_value(timestamp, &x_bits, &y_bits);
			xy = ((u64)y_bits << 32) | (u64)x_bits;
			if (mem_write_mm(mm, slot->start + off +
					 DFM_GYRO_DATA_OFF,
					 &xy, sizeof(xy)) == 0) {
				atomic64_inc(&dfm_gyro_direct_writes);
				if (timestamp > slot->last_ts) {
					slot->last_ts = timestamp;
					*new_event = true;
				}
			}
		}
	}
	return 0;
}

static void dfm_gyro_direct_work_fn(struct work_struct *work)
{
	struct mm_struct *mm = READ_ONCE(dfm_gyro_direct_mm);
	struct task_struct *task = READ_ONCE(dfm_gyro_direct_task);
	void *buf = READ_ONCE(dfm_gyro_direct_buf);
	unsigned int i = 0;
	bool new_event = false;

	(void)work;
	if (!READ_ONCE(dfm_gyro_direct_active) ||
	    !READ_ONCE(dfm_gyro_enabled))
		return;
	if (!task || !mm || !buf)
		return;
	/* Direct accesses use the mm pinned at SET time.  A numeric tgid may be
	 * recycled after exit, and exec replaces task->mm while retaining the
	 * tgid; retire instead of following either into another address space. */
	if (!dfm_gyro_target_alive(task) || READ_ONCE(task->mm) != mm) {
		/* Retire only; direct_start()/direct_stop() release the task
		 * reference and buffer under state_mutex.  Freeing them from
		 * this worker could race the watchdog calling direct_start(). */
		WRITE_ONCE(dfm_gyro_direct_active, false);
		return;
	}

	/* Discover late-created channels immediately; while ranges are known,
	 * periodically look for additional mappings of the queue. */
	if (dfm_gyro_direct_nr_ranges == 0 ||
	    time_after_eq(jiffies, dfm_gyro_direct_next_enum)) {
		dfm_gyro_direct_collect_ranges(mm, buf);
		dfm_gyro_direct_next_enum = jiffies +
			msecs_to_jiffies(dfm_gyro_direct_nr_ranges ?
					 DFM_GYRO_DIRECT_RESCAN_MS :
					 DFM_GYRO_DIRECT_DISCOVER_MS);
	}

	while (i < dfm_gyro_direct_nr_ranges) {
		struct dfm_gyro_direct_range *slot =
			&dfm_gyro_direct_ranges[i];
		int ret = dfm_gyro_direct_scan_range(mm, slot, buf, &new_event);

		if (ret) {
			if (++slot->fail_streak >= DFM_GYRO_DIRECT_DROP_FAILS) {
				/* Mapping vanished or became unreadable: forget it
				 * and rediscover as soon as possible. */
				dfm_gyro_direct_drop_range(i);
				dfm_gyro_direct_next_enum = jiffies;
				continue;
			}
		} else {
			slot->fail_streak = 0;
		}
		i++;
	}
	if (READ_ONCE(dfm_gyro_direct_active) &&
	    READ_ONCE(dfm_gyro_enabled))
		schedule_delayed_work(&dfm_gyro_direct_work,
				      msecs_to_jiffies(new_event ?
					DFM_GYRO_DIRECT_INTERVAL_MS :
					(dfm_gyro_direct_nr_ranges ?
					 DFM_GYRO_DIRECT_IDLE_MS :
					 DFM_GYRO_DIRECT_DISCOVER_MS)));
}

static void dfm_gyro_direct_release_resources(void)
{
	if (dfm_gyro_direct_mm) {
		mmput(dfm_gyro_direct_mm);
		dfm_gyro_direct_mm = NULL;
	}
	if (dfm_gyro_direct_task) {
		put_task_struct(dfm_gyro_direct_task);
		dfm_gyro_direct_task = NULL;
	}
	if (dfm_gyro_direct_buf) {
		kvfree(dfm_gyro_direct_buf);
		dfm_gyro_direct_buf = NULL;
	}
	dfm_gyro_direct_nr_ranges = 0;
	memset(dfm_gyro_direct_ranges, 0, sizeof(dfm_gyro_direct_ranges));
	dfm_gyro_direct_next_enum = 0;
}

static void dfm_gyro_direct_stop(void)
{
	WRITE_ONCE(dfm_gyro_direct_active, false);
	cancel_delayed_work_sync(&dfm_gyro_direct_work);
	dfm_gyro_direct_release_resources();
}

static int dfm_gyro_direct_start(struct task_struct *target)
{
	struct task_struct *task;
	struct mm_struct *mm;
	void *buf;

	if (READ_ONCE(dfm_gyro_direct_active))
		return 0;
	/* A previous worker may have retired after target exit/exec; its
	 * task/mm/buffer are still owned here until the next start or stop. */
	if (dfm_gyro_direct_task || dfm_gyro_direct_mm ||
	    dfm_gyro_direct_buf)
		dfm_gyro_direct_stop();

	if (!target || !dfm_gyro_target_alive(target))
		return -ESRCH;
	task = target;
	get_task_struct(task);
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return -ESRCH;
	}
	buf = kvmalloc(DFM_GYRO_DIRECT_MAX_BYTES, GFP_KERNEL);
	if (!buf) {
		mmput(mm);
		put_task_struct(task);
		return -ENOMEM;
	}

	dfm_gyro_direct_task = task;
	dfm_gyro_direct_mm = mm;
	dfm_gyro_direct_buf = buf;
	dfm_gyro_direct_nr_ranges = 0;
	memset(dfm_gyro_direct_ranges, 0, sizeof(dfm_gyro_direct_ranges));
	dfm_gyro_direct_next_enum = jiffies;
	WRITE_ONCE(dfm_gyro_direct_active, true);
	/* Start immediately even if the app has not created the direct channel
	 * yet; the worker discovers the ring once it publishes records. */
	schedule_delayed_work(&dfm_gyro_direct_work, msecs_to_jiffies(1));
	return 0;
}

/*
 * Watchdog for the shared-memory scanner.
 *
 * The kretprobe and SensorDirectChannel paths stay active together for the
 * whole session: anti-cheat compares samples returned by the sensor syscall
 * with the records in the direct ring, so pausing the scanner while the
 * primary path rewrites would expose mismatched x/y values.  This callback
 * only restarts a scanner that retired after target death/exec or after its
 * ranges vanished; a healthy scanner keeps rescheduling itself.
 *
 * We must never take state_mutex with a plain lock here: disable/remove
 * holds it while cancel_delayed_work_sync() waits for this callback.  Losing
 * mutex_trylock() to a brief QUERY/SET therefore requeues instead of exiting.
 */
static void dfm_gyro_fallback_work_fn(struct work_struct *work)
{
	(void)work;
	if (!mutex_trylock(&state_mutex)) {
		if (READ_ONCE(dfm_gyro_enabled))
			mod_delayed_work(system_wq, &dfm_gyro_fallback_work,
					 msecs_to_jiffies(100));
		return;
	}
	if (!READ_ONCE(dfm_gyro_enabled) ||
	    !READ_ONCE(dfm_gyro_registered) ||
	    !dfm_gyro_target_alive(READ_ONCE(dfm_gyro_target_task)))
		goto out_unlock;

	if (!READ_ONCE(dfm_gyro_direct_active))
		(void)dfm_gyro_direct_start(READ_ONCE(dfm_gyro_target_task));

	if (READ_ONCE(dfm_gyro_enabled) && READ_ONCE(dfm_gyro_registered) &&
	    dfm_gyro_target_alive(READ_ONCE(dfm_gyro_target_task)))
		mod_delayed_work(system_wq, &dfm_gyro_fallback_work,
				 msecs_to_jiffies(DFM_GYRO_FALLBACK_RETRY_MS));
out_unlock:
	mutex_unlock(&state_mutex);
}

static void dfm_gyro_fallback_start_locked(void)
{
	/* Start both channels together.  The watchdog only repairs a scanner
	 * that has retired. */
	(void)dfm_gyro_direct_start(READ_ONCE(dfm_gyro_target_task));
	mod_delayed_work(system_wq, &dfm_gyro_fallback_work,
			 msecs_to_jiffies(DFM_GYRO_FALLBACK_RETRY_MS));
}

static void dfm_gyro_fallback_stop_locked(void)
{
	cancel_delayed_work_sync(&dfm_gyro_fallback_work);
}

static int dfm_gyro_read32(struct iovec *iov, unsigned int n,
			   unsigned long off, u32 *out)
{
	unsigned int i;
	unsigned long base = 0;
	u32 val;

	for (i = 0; i < n; i++) {
		unsigned long len = iov[i].iov_len;
		void __user *p;

		if (len > ULONG_MAX - base)
			return -EFAULT;
		/* A 4-byte field must fit entirely inside one iovec segment;
		 * segments are not guaranteed to be contiguous in user memory. */
		if (len >= sizeof(val) && off >= base &&
		    off - base <= len - sizeof(val)) {
			/* MTE heap pointers carry a top-byte tag; untag before
			 * handing the address to the nofault copy helper. */
			p = (void __user *)untagged_addr(
				(unsigned long)((char __user *)iov[i].iov_base +
						(off - base)));
			if (dfm_gyro_copy_from_user(&val, (u32 __user *)p,
						    sizeof(val)))
				return -EFAULT;
			*out = val;
			return 0;
		}
		base += len;
	}
	return -EFAULT;
}

static int dfm_gyro_read64(struct iovec *iov, unsigned int n,
			   unsigned long off, u64 *out)
{
	unsigned int i;
	unsigned long base = 0;
	u64 val;

	for (i = 0; i < n; i++) {
		unsigned long len = iov[i].iov_len;
		void __user *p;

		if (len > ULONG_MAX - base)
			return -EFAULT;
		/* The timestamp must fit in one segment to be read atomically. */
		if (len >= sizeof(val) && off >= base &&
		    off - base <= len - sizeof(val)) {
			p = (void __user *)untagged_addr(
				(unsigned long)((char __user *)iov[i].iov_base +
						(off - base)));
			if (dfm_gyro_copy_from_user(&val, (u64 __user *)p,
						    sizeof(val)))
				return -EFAULT;
			*out = val;
			return 0;
		}
		base += len;
	}
	return -EFAULT;
}

static int dfm_gyro_write64(struct iovec *iov, unsigned int n,
			    unsigned long off, u64 val)
{
	unsigned int i;
	unsigned long base = 0;

	for (i = 0; i < n; i++) {
		unsigned long len = iov[i].iov_len;
		void __user *p;

		if (len > ULONG_MAX - base)
			return -EFAULT;
		/* x/y must be one contiguous 8-byte field in a single segment;
		 * otherwise a two-step write could leave x modified if y faults. */
		if (len >= sizeof(val) && off >= base &&
		    off - base <= len - sizeof(val)) {
			p = (void __user *)untagged_addr(
				(unsigned long)((char __user *)iov[i].iov_base +
						(off - base)));
			return dfm_gyro_copy_to_user((u64 __user *)p, &val,
						     sizeof(val));
		}
		base += len;
	}
	return -EFAULT;
}

static void dfm_gyro_capture(struct iovec *iov, unsigned int n,
			     unsigned long total)
{
	u32 s[3];
	unsigned int slot;

	if (READ_ONCE(dfm_gyro_sample_count) >= ARRAY_SIZE(dfm_gyro_samples))
		return;
	/* Only sample buffers made of complete ASensorEvent records and
	 * reasonably sized; ordinary file/network reads are ignored. */
	if (total < DFM_GYRO_EVENT_SIZE || total % DFM_GYRO_EVENT_SIZE)
		return;
	if (total > DFM_GYRO_EVENT_SIZE * 64ul)
		return;
	if (dfm_gyro_read32(iov, n, 0, &s[0]) ||
	    dfm_gyro_read32(iov, n, 4, &s[1]) ||
	    dfm_gyro_read32(iov, n, 8, &s[2]))
		return;
	slot = READ_ONCE(dfm_gyro_sample_count);
	if (slot >= ARRAY_SIZE(dfm_gyro_samples))
		return;
	dfm_gyro_samples[slot][0] = s[0];
	dfm_gyro_samples[slot][1] = s[1];
	dfm_gyro_samples[slot][2] = s[2];
	WRITE_ONCE(dfm_gyro_sample_count, slot + 1);
}

static void dfm_gyro_rewrite(struct iovec *iov, unsigned int n,
			     unsigned long total)
{
	unsigned long off;

	for (off = 0; off + DFM_GYRO_EVENT_SIZE <= total;
	     off += DFM_GYRO_EVENT_SIZE) {
		u32 type = 0, x_bits, y_bits;
		u64 timestamp;
		bool found = false;

		/* 只认 HAL ASensorEvent 的 type@+0x08。不要用 +0x04 的
		 * NDK 猜测回退：HAL 的 sensor id 也可能是 4/16，会把
		 * 加速度计/磁力计误判成陀螺仪，产生改写副作用。
		 */
		if (!dfm_gyro_read32(iov, n, off + DFM_GYRO_TYPE_HAL, &type) &&
		    (type == DFM_GYRO_TYPE_CAL || type == DFM_GYRO_TYPE_UNCAL))
			found = true;
		if (!found)
			continue;

		atomic64_inc(&dfm_gyro_processed);
		if (!dfm_gyro_read64(iov, n, off + 0x10, &timestamp)) {
			dfm_gyro_resolve_value(timestamp, &x_bits, &y_bits);
		} else {
			x_bits = READ_ONCE(dfm_gyro_x_bits);
			y_bits = READ_ONCE(dfm_gyro_y_bits);
		}
		/* Write x/y as one 64-bit pair so a fault cannot leave x half-updated. */
		if (dfm_gyro_write64(iov, n, off + DFM_GYRO_DATA_OFF,
				     ((u64)y_bits << 32) | (u64)x_bits))
			continue;
		atomic64_inc(&dfm_gyro_rewritten);
	}
}

/*
 * __arm64_sys_* entry takes a struct pt_regs * in x0. The real syscall
 * arguments live in the pointed-to user register frame.
 */
static int dfm_gyro_entry(struct kretprobe_instance *ri, struct pt_regs *regs,
			  unsigned int idx)
{
	struct dfm_gyro_ctx *ctx = (struct dfm_gyro_ctx *)ri->data;
	struct pt_regs *ur;
	struct user_msghdr umh;

	memset(ctx, 0, sizeof(*ctx));
	if (!READ_ONCE(dfm_gyro_enabled) || !READ_ONCE(dfm_gyro_registered))
		return 1;

	if (!dfm_gyro_target_is_current())
		return 1;

	ur = (struct pt_regs *)regs->regs[0];
	if (!ur || !user_mode(ur))
		return 1;

	/* A target switch may race an in-flight syscall; remember the
	 * originating process so the return handler cannot rewrite a buffer
	 * belonging to the old target with the new target's x/y. */
	ctx->tgid = current->tgid;
	atomic64_inc(&dfm_gyro_entries);

	if (dfm_gyro_candidates[idx].flat) {
		ctx->flat = true;
		/* Android 14+ MTE heap pointers carry a top-byte tag.  The
		 * nofault copy helpers do not strip it on every KMI, so keep the
		 * canonical user address in the context. */
		ctx->buf = (void __user *)untagged_addr(
			ur->regs[dfm_gyro_candidates[idx].buf_reg]);
		ctx->len = (unsigned long)ur->regs[dfm_gyro_candidates[idx].len_reg];
		if (!ctx->buf || ctx->len < DFM_GYRO_EVENT_SIZE)
			return 1;
		/* Do not require len to be an exact multiple: games may pass a
		 * larger read buffer; rewrite only complete events. */
		return 0;
	}

	/* __arm64_sys_recvmsg(fd, msg, flags): the wrapper's pt_regs pointer
	 * is x0, so the user msghdr pointer is x1; x2 is the flags value. */
	if (dfm_gyro_copy_from_user(&umh,
			(void __user *)untagged_addr(ur->regs[1]), sizeof(umh)))
		return 1;
	if (!umh.msg_iov || !umh.msg_iovlen || umh.msg_iovlen > DFM_GYRO_IOV_MAX)
		return 1;

	ctx->flat = false;
	ctx->iov = (struct iovec __user *)untagged_addr(
		(unsigned long)umh.msg_iov);
	ctx->iovlen = (unsigned int)umh.msg_iovlen;
	return 0;
}

static int dfm_gyro_entry_0(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return dfm_gyro_entry(ri, regs, 0);
}

static int dfm_gyro_entry_1(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return dfm_gyro_entry(ri, regs, 1);
}

static int dfm_gyro_entry_2(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return dfm_gyro_entry(ri, regs, 2);
}

static int dfm_gyro_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct dfm_gyro_ctx *ctx = (struct dfm_gyro_ctx *)ri->data;
	struct iovec iov[DFM_GYRO_IOV_MAX];
	unsigned long total;
	long ret;

	if (!ctx->flat && !ctx->iov)
		return 0;

	ret = (long)regs_return_value(regs);
	if (ret <= 0)
		return 0;
	/* DISABLE may race an in-flight syscall; don't rewrite after disable. */
	if (!READ_ONCE(dfm_gyro_enabled))
		return 0;
	/* Do not rewrite the old target's buffer after a target switch, nor a
	 * recycled pid that now belongs to an unrelated process. */
	if (!dfm_gyro_target_is_current())
		return 0;
	total = (unsigned long)ret;

	if (ctx->flat) {
		struct iovec one;

		if (total > ctx->len)
			return 0;
		one.iov_base = ctx->buf;
		one.iov_len = total;
		dfm_gyro_capture(&one, 1, total);
		dfm_gyro_rewrite(&one, 1, total);
		return 0;
	}

	if (!ctx->iovlen || ctx->iovlen > DFM_GYRO_IOV_MAX)
		return 0;
	if (dfm_gyro_copy_from_user(iov, ctx->iov,
				   ctx->iovlen * sizeof(struct iovec)))
		return 0;

	dfm_gyro_capture(iov, ctx->iovlen, total);
	dfm_gyro_rewrite(iov, ctx->iovlen, total);
	return 0;
}

static void dfm_gyro_unregister_locked(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(dfm_gyro_probes); i++) {
		if (dfm_gyro_probe_live[i]) {
			unregister_kretprobe(&dfm_gyro_probes[i]);
			dfm_gyro_probe_live[i] = false;
		}
	}
	WRITE_ONCE(dfm_gyro_registered, false);
}

static int dfm_gyro_register_locked(void)
{
	unsigned int i;
	unsigned int live = 0;
	int ret;

	if (READ_ONCE(dfm_gyro_registered))
		return 0;

	for (i = 0; i < ARRAY_SIZE(dfm_gyro_candidates); i++) {
		struct kretprobe *probe = &dfm_gyro_probes[i];

		dfm_gyro_probe_live[i] = false;
		memset(probe, 0, sizeof(*probe));
		probe->kp.symbol_name = dfm_gyro_candidates[i].name;
		probe->entry_handler = dfm_gyro_candidates[i].entry;
		probe->handler = dfm_gyro_ret;
		probe->maxactive = DFM_GYRO_MAXACTIVE;
		probe->data_size = sizeof(struct dfm_gyro_ctx);

		ret = register_kretprobe(probe);
		if (ret)
			continue;
		dfm_gyro_probe_live[i] = true;
		live++;
	}

	if (!live)
		return -ENOENT;
	WRITE_ONCE(dfm_gyro_registered, true);
	return 0;
}

int dfm_gyro_init(void)
{
	mutex_init(&state_mutex);
	INIT_DELAYED_WORK(&dfm_gyro_direct_work, dfm_gyro_direct_work_fn);
	INIT_DELAYED_WORK(&dfm_gyro_fallback_work, dfm_gyro_fallback_work_fn);
	dfm_gyro_direct_task = NULL;
	dfm_gyro_direct_mm = NULL;
	dfm_gyro_direct_buf = NULL;
	dfm_gyro_direct_nr_ranges = 0;
	memset(dfm_gyro_direct_ranges, 0, sizeof(dfm_gyro_direct_ranges));
	dfm_gyro_direct_next_enum = 0;
	WRITE_ONCE(dfm_gyro_direct_active, false);
	atomic64_set(&dfm_gyro_direct_events, 0);
	atomic64_set(&dfm_gyro_direct_writes, 0);
	dfm_gyro_registered = false;
	dfm_gyro_enabled = false;
	dfm_gyro_tgid = 0;
	WRITE_ONCE(dfm_gyro_target_task, NULL);
	atomic64_set(&dfm_gyro_processed, 0);
	atomic64_set(&dfm_gyro_rewritten, 0);
	atomic64_set(&dfm_gyro_entries, 0);
	memset(dfm_gyro_probe_live, 0, sizeof(dfm_gyro_probe_live));
	memset(dfm_gyro_samples, 0, sizeof(dfm_gyro_samples));
	WRITE_ONCE(dfm_gyro_sample_count, 0);
	return 0;
}

void dfm_gyro_exit(void)
{
	mutex_lock(&state_mutex);
	WRITE_ONCE(dfm_gyro_enabled, false);
	dfm_gyro_fallback_stop_locked();
	dfm_gyro_direct_stop();
	dfm_gyro_unregister_locked();
	{
		struct task_struct *target = READ_ONCE(dfm_gyro_target_task);

		WRITE_ONCE(dfm_gyro_target_task, NULL);
		if (target)
			put_task_struct(target);
	}
	mutex_unlock(&state_mutex);
	mutex_destroy(&state_mutex);
}

long dfm_gyro_ioctl(void __user *arg)
{
	struct dfm_gyro_req req;
	long ret = 0;
	bool same_target = false;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	if (req.abi_version != DFM_GYRO_ABI_VERSION)
		return -EPROTO;

	mutex_lock(&state_mutex);
	switch (req.cmd) {
	case DFM_GYRO_CMD_SET:
		if (req.pid <= 0) {
			ret = -EINVAL;
			break;
		}
		/* gyro_update() calls SET repeatedly with the same target.  Keep
		 * the existing probes/direct worker alive and only change x/y;
		 * otherwise every update would cancel and rescan the queue. */
		same_target = READ_ONCE(dfm_gyro_tgid) == req.pid &&
			      READ_ONCE(dfm_gyro_enabled) &&
			      READ_ONCE(dfm_gyro_registered) &&
			      dfm_gyro_target_alive(READ_ONCE(dfm_gyro_target_task));
		if (same_target) {
			WRITE_ONCE(dfm_gyro_x_bits, req.x_bits);
			WRITE_ONCE(dfm_gyro_y_bits, req.y_bits);
			/* Repair a scanner that retired (for example after exec
			 * replaced the pinned mm); a healthy scanner keeps running
			 * while only the injected x/y values change. */
			if (!READ_ONCE(dfm_gyro_direct_active))
				(void)dfm_gyro_direct_start(
					READ_ONCE(dfm_gyro_target_task));
			break;
		}
		{
			struct task_struct *replacement =
				dfm_gyro_direct_get_task(req.pid);
			struct task_struct *previous;

			if (!replacement) {
				ret = -ESRCH;
				break;
			}
			WRITE_ONCE(dfm_gyro_x_bits, req.x_bits);
			WRITE_ONCE(dfm_gyro_y_bits, req.y_bits);
			dfm_gyro_fallback_stop_locked();
			dfm_gyro_direct_stop();
			previous = READ_ONCE(dfm_gyro_target_task);
			WRITE_ONCE(dfm_gyro_target_task, replacement);
			if (previous)
				put_task_struct(previous);
		}
		WRITE_ONCE(dfm_gyro_tgid, req.pid);
		WRITE_ONCE(dfm_gyro_sample_count, 0);
		memset(dfm_gyro_samples, 0, sizeof(dfm_gyro_samples));
		WRITE_ONCE(dfm_gyro_enabled, true);
		ret = dfm_gyro_register_locked();
		if (ret)
			WRITE_ONCE(dfm_gyro_enabled, false);
		if (!ret)
			dfm_gyro_fallback_start_locked();
		break;
	case DFM_GYRO_CMD_ENABLE:
		if (READ_ONCE(dfm_gyro_tgid) <= 0) {
			ret = -EINVAL;
			break;
		}
		WRITE_ONCE(dfm_gyro_enabled, true);
		ret = dfm_gyro_register_locked();
		if (ret)
			WRITE_ONCE(dfm_gyro_enabled, false);
		if (!ret)
			dfm_gyro_fallback_start_locked();
		break;
	case DFM_GYRO_CMD_DISABLE:
		WRITE_ONCE(dfm_gyro_enabled, false);
		dfm_gyro_fallback_stop_locked();
		dfm_gyro_direct_stop();
		dfm_gyro_unregister_locked();
		break;
	case DFM_GYRO_CMD_REMOVE:
		WRITE_ONCE(dfm_gyro_enabled, false);
		dfm_gyro_fallback_stop_locked();
		dfm_gyro_direct_stop();
		dfm_gyro_unregister_locked();
		WRITE_ONCE(dfm_gyro_tgid, 0);
		{
			struct task_struct *target = READ_ONCE(dfm_gyro_target_task);

			WRITE_ONCE(dfm_gyro_target_task, NULL);
			if (target)
				put_task_struct(target);
		}
		break;
	case DFM_GYRO_CMD_QUERY:
		break;
	default:
		ret = -EINVAL;
		break;
	}

	req.enable = READ_ONCE(dfm_gyro_enabled);
	req.active = READ_ONCE(dfm_gyro_registered);
	req.pid = READ_ONCE(dfm_gyro_tgid);
	req.processed = (u32)atomic64_read(&dfm_gyro_processed);
	req.rewritten = (u32)atomic64_read(&dfm_gyro_rewritten);
	req.reserved[0] = 0;
	{
		unsigned int i;

		for (i = 0; i < ARRAY_SIZE(dfm_gyro_probes); i++)
			if (dfm_gyro_probe_live[i])
				req.reserved[0] |= 1u << i;
	}
	req.reserved[1] = (u32)atomic64_read(&dfm_gyro_entries);
	req.reserved[2] = (dfm_copy_from_user_nofault ? 1u : 0u) |
			  (dfm_copy_to_user_nofault ? 2u : 0u) |
			  (READ_ONCE(dfm_gyro_direct_active) ? 4u : 0u);
	req.sample_count = READ_ONCE(dfm_gyro_sample_count);
	memcpy(req.samples, dfm_gyro_samples, sizeof(req.samples));
	req.direct_events = (u32)atomic64_read(&dfm_gyro_direct_events);
	req.direct_writes = (u32)atomic64_read(&dfm_gyro_direct_writes);
	/* Best-effort diagnostic only: the worker owns the range table and
	 * may add or drop entries while QUERY runs. */
	req.direct_addr = READ_ONCE(dfm_gyro_direct_nr_ranges) ?
			  (u64)READ_ONCE(dfm_gyro_direct_ranges[0].start) : 0;
	mutex_unlock(&state_mutex);

	if (ret)
		return ret;
	if (copy_to_user(arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}
