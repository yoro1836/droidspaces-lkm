// SPDX-License-Identifier: GPL-2.0-only
/*
 * droid_lkm_pids — pids 控制器仿真（6.1 移植版）
 *
 * 移植自 ai-luo2006/droidspaces-6.12-pmb110 的 Plan B 设计，针对
 * OPPO Find X7 / MT6989 / 6.1.157-android14-11 / KMI android14-6.1。
 *
 * 与 6.12 原版的差异：
 *   - 不依赖 HooKern / Type_info / KernCall 框架，探针用 KallRecon 解析后的
 *     可选 register_kprobe()（见 common.c，解析不到就降级不装）；
 *   - hk_regs_return() 等价为 regs->pc = regs->regs[30]（arm64 LR）；
 *   - 显示层用 kretprobe 追加输出，不用 inline hook；
 *   - KallRecon 复用本仓库 net_ip6nat/kr/ 的 6.1 版。
 *
 * 三层设计（与原版一致）：
 *   显示层   kretprobe 在 cgroup_controllers_show / proc_cgroupstats_show
 *            返回前追加 "pids"，让 Droidspaces 的检查项变绿
 *   文件层   cgroup_add_dfl_cftypes() 在 memory 控制器上挂
 *            pids.max / pids.current / pids.stats
 *   执行层   kprobe 拦 cgroup_can_fork，超限时写 -EAGAIN 并直接返回
 *            （函数体不执行），cgroup_post_fork 记账 +1，
 *            cgroup_exit 记账 -1，cgroup_rmdir 清状态
 *
 * 加载方式：insmod，不设开机自启。所有探针 best-effort，
 * 装不上就跳过，内核保持原样，绝不 panic。
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/xarray.h>
#include <linux/cgroup.h>
#include <linux/cgroup-defs.h>
#include <linux/kernfs.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/atomic.h>
#include <linux/seq_file.h>
#include <linux/version.h>
#include <linux/smp.h>
#include <linux/spinlock.h>

#include "kallrecon/core.h"
#include "hk/hk.h"
#include "hk/hk_inline.h"
#include "common.h"

#define TAG "droid_lkm_pids"
#define pids_info(fmt, ...)  pr_info("[" TAG "] " fmt, ##__VA_ARGS__)
#define pids_warn(fmt, ...)  pr_warn("[" TAG "] " fmt, ##__VA_ARGS__)
#define pids_err(fmt, ...)   pr_err("[" TAG "] " fmt, ##__VA_ARGS__)

/* ---------------------------------------------------------------- 状态 --- */

/* per-cgroup 状态，key 是 struct cgroup * */
struct pids_priv {
	atomic64_t counter;	/* 本 cgroup + 所有后代（层级累加） */
	atomic64_t limit;	/* 0=未启用; S64_MAX="max" 无限 */
	atomic_t dead;		/* 1=cgroup 已 rmdir，等待回收 */
};

static DEFINE_XARRAY(pids_xa);

/*
 * [安全] 条目生命周期（与 cpu 模块同样的三处缺陷）。
 *
 * 原实现：xarray 存裸 struct cgroup *，cgroup_rmdir kprobe 里直接
 * xa_erase，而且**没有 kfree** —— 每条 pids_priv 永久泄漏。更麻烦的是
 * cgroup 释放后指针可能被新 cgroup 复用，新容器就会意外继承上一个容器
 * 的 pids 限制。
 *
 * 现在：建条目时用 percpu_ref_get(&cgrp->self.refcnt) 抓住 cgroup（等价
 * 内核 cgroup_get()），条目存活期间该地址不会被复用；kprobe 只置 dead，
 * 由 reaper 工作队列摘条目、drop 引用并按 RCU 安全释放。
 */
static DEFINE_MUTEX(pids_lock);

static void pids_cgroup_get(struct cgroup *cgrp)
{
	if (!(READ_ONCE(cgrp->self.flags) & CSS_NO_REF))
		percpu_ref_get(&cgrp->self.refcnt);
}

static void pids_cgroup_put(struct cgroup *cgrp)
{
	if (!(READ_ONCE(cgrp->self.flags) & CSS_NO_REF))
		percpu_ref_put(&cgrp->self.refcnt);
}

/* 索引已摘除；可睡眠上下文调用 */
static void pids_free_entry(unsigned long idx, struct pids_priv *p)
{
	pids_cgroup_put((struct cgroup *)idx);
	synchronize_rcu();
	kfree(p);
}

/* 读方进入 rcu_read_lock() 后可安全解引用 */
static struct pids_priv *pids_find(struct cgroup *cgrp)
{
	return xa_load(&pids_xa, (unsigned long)cgrp);
}

#define pids_next_ancestor(c)	((c)->self.parent ? (c)->self.parent->cgroup : NULL)

/* 层级检查：沿祖先链，任何一个祖先超限就 -EAGAIN */
static int pids_check(struct cgroup *cgrp)
{
	struct cgroup *c;

	for (c = cgrp; c; c = pids_next_ancestor(c)) {
		struct pids_priv *p = pids_find(c);
		s64 limit;

		if (!p)
			continue;
		limit = atomic64_read(&p->limit);
		if (limit <= 0 || limit == S64_MAX)
			continue;
		if (atomic64_read(&p->counter) + 1 > limit)
			return -EAGAIN;
	}
	return 0;
}

/* 层级记账：+1 或 -1，沿祖先链累加 */
static void pids_charge(struct cgroup *cgrp, int add)
{
	struct cgroup *c;

	for (c = cgrp; c; c = pids_next_ancestor(c)) {
		struct pids_priv *p = pids_find(c);
		long v;

		if (!p)
			continue;
		if (atomic64_read(&p->limit) <= 0)
			continue;
		v = atomic64_add_return(add, &p->counter);
		if (v < 0)
			atomic64_set(&p->counter, 0);
	}
}

/* ------------------------------------------------------------ 布局校验 ---
 *
 * struct css_set 以 subsys[CGROUP_SUBSYS_COUNT] 开头，dfl_cgrp 的偏移取决于
 * 运行内核编译了多少个控制器。运行时从 cgroup_subsys[] 数出实际个数，换算
 * 偏移后双重校验。校验失败就不装 fork/exit 探针，只留显示层和文件层。
 */

static unsigned long ctl_css_dfl_cgrp_off;
static unsigned long ctl_task_cgroups_off;
static unsigned long ctl_kargs_cset_off;
static unsigned long ctl_kn_priv_off;
static bool ctl_layout_ok;



static void ctl_layout_init(void)
{
	struct ctl_layout lay;
	int ret;

	/*
	 * 布局探测（解析锚点 → 数控制器 → 修正偏移 → 两重校验）搬到
	 * common.c，和 droid_lkm_cpu 共用一份。原先两个模块各写一遍，
	 * 而且校验强度已经漂移（cpu 少了 init_task.cgroups 那一重）。
	 */
	ret = ctl_layout_probe(&lay, "droid_lkm_pids");
	if (ret) {
		pids_warn("layout probe failed (%d), hooks stay off\n", ret);
		return;
	}

	ctl_css_dfl_cgrp_off = lay.css_dfl_cgrp_off;
	ctl_task_cgroups_off = lay.task_cgroups_off;
	ctl_kargs_cset_off = offsetof(struct kernel_clone_args, cset);
	ctl_kn_priv_off = lay.kn_priv_off;

	ctl_layout_ok = true;
	pids_info("layout verified: controllers=%d (built against %d)\n",
		  lay.controllers, lay.built_against);
}

static struct cgroup *ctl_css_dfl_cgrp(struct css_set *cset)
{
	unsigned long v;

	if (!ctl_layout_ok || !cset)
		return NULL;
	if (!ctl_read_ptr((unsigned long)cset + ctl_css_dfl_cgrp_off, &v))
		return NULL;
	return (struct cgroup *)v;
}

static struct cgroup *ctl_task_dfl_cgrp(struct task_struct *tsk)
{
	unsigned long v;

	if (!ctl_layout_ok || !tsk)
		return NULL;
	if (!ctl_read_ptr((unsigned long)tsk + ctl_task_cgroups_off, &v))
		return NULL;
	return ctl_css_dfl_cgrp((struct css_set *)v);
}

/* ------------------------------------------------------------ 诊断计数 --- */

static atomic_t ctl_n_subtree;
static atomic_t ctl_n_strip;
static atomic_t ctl_n_rewrite;
static atomic_t ctl_n_fork;
static atomic_t ctl_n_charged;
static atomic_t ctl_n_refused;
static atomic_t ctl_n_rmdir;

/* -------------------------------------------------- B3 subtree 翻译 --- */

static const char *const ctl_strip_names[] = { "pids", "cpu" };

static void ctl_blank_name(char *buf, size_t nbytes, const char *name)
{
	size_t nlen = strlen(name);
	size_t i;

	for (i = 0; i + nlen <= nbytes; i++) {
		size_t start = i;
		size_t end = i + nlen;

		if (memcmp(buf + i, name, nlen) != 0)
			continue;
		/* token 边界：cpuset 不能被削成 set */
		if (end < nbytes && buf[end] != ' ' && buf[end] != '\n' &&
		    buf[end] != '\t')
			continue;
		if (start > 0 && (buf[start - 1] == '+' || buf[start - 1] == '-'))
			start--;
		memset(buf + start, ' ', end - start);
		atomic_inc(&ctl_n_strip);
		i = end - 1;
	}
}

/*
 * 重写目标 buffer。不能用 per-CPU buffer：
 *   preempt_enable() 后函数体(strstrip/strsep)执行时进程可能已迁移到别的
 *   CPU，per-CPU 槽位被同函数的新调用覆盖，strsep 读不到 NUL 就越界，
 *   FORTIFY 报 count=SIZE_MAX 然后 SIGABRT。
 * 改成全局 buffer：cgroup.subtree_control 的写路径全程持 cgroup_mutex，
 * 天然串行，不存在并发覆盖。
 */
static char ctl_rw_buf[32];

/*
 * 两张观测表（rewritten / mem_seen）的锁。kprobe pre-handler 可能在多个 CPU
 * 上并发进入（它跑在被钩函数拿 cgroup_mutex 之前），表访问必须串行。
 * spin_lock_irqsave 在原子上下文合法，不会睡眠。
 */
static DEFINE_SPINLOCK(ctl_obs_lock);

#define CTL_REWRITTEN_MAX 8
static unsigned long ctl_rewritten[CTL_REWRITTEN_MAX];
static int ctl_n_rewritten;

static bool ctl_already_rewritten(unsigned long cgrp)
{
	int i;
	bool found = false;
	unsigned long flags;

	if (!cgrp)
		return false;
	spin_lock_irqsave(&ctl_obs_lock, flags);
	for (i = 0; i < ctl_n_rewritten; i++) {
		if (ctl_rewritten[i] == cgrp) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&ctl_obs_lock, flags);
	return found;
}

static void ctl_note_rewritten(unsigned long cgrp)
{
	int i;
	unsigned long flags;

	if (!cgrp || ctl_n_rewritten >= CTL_REWRITTEN_MAX)
		return;
	spin_lock_irqsave(&ctl_obs_lock, flags);
	for (i = 0; i < ctl_n_rewritten; i++)
		if (ctl_rewritten[i] == cgrp)
			break;
	if (i == ctl_n_rewritten && ctl_n_rewritten < CTL_REWRITTEN_MAX)
		ctl_rewritten[ctl_n_rewritten++] = cgrp;
	spin_unlock_irqrestore(&ctl_obs_lock, flags);
}

static void ctl_forget_rewritten(unsigned long cgrp)
{
	int i, j;
	unsigned long flags;

	if (!cgrp)
		return;
	spin_lock_irqsave(&ctl_obs_lock, flags);
	for (i = 0; i < ctl_n_rewritten; i++) {
		if (ctl_rewritten[i] != cgrp)
			continue;
		for (j = i + 1; j < ctl_n_rewritten; j++)
			ctl_rewritten[j - 1] = ctl_rewritten[j];
		ctl_n_rewritten--;
		break;
	}
	spin_unlock_irqrestore(&ctl_obs_lock, flags);
}

/*
 * memory 启用状态的观测表。
 *
 * 为什么不能查 kernfs：本文件是 kprobe pre-handler，原子上下文（关抢占、
 * 关中断），任何可能睡眠的调用都不允许。老实现用
 * kernfs_find_and_get(of->kn->parent, "memory.current") 判断 memory 是否
 * 已启用，而 kernfs_find_and_get_ns() 会 down_read(&kernfs_rwsem) ——
 * 一旦有竞争就 schedule。实测（PHZ110 / Anland 5.x）就是这条路径：
 *
 *   BUG: scheduling while atomic: systemd/29572
 *   __schedule -> schedule_preempt_disabled -> down_read
 *   -> kernfs_find_and_get_ns -> ctl_subtree_pre [droid_lkm_pids]
 *
 * 之后 preempt 计数被破坏，连锁出 del_timer_sync / GIC warning 和看门狗
 * 重启。kprobe 处理器不是"偶尔不能睡"，是绝不能睡。
 *
 * 改为只信自己的观测：所有对 cgroup.subtree_control 的写都经过本钩子，
 * 见过 +memory 就把该 cgroup 记下来；后续 +pids 的 rewrite 先查这张表。
 * 表操作只用 spin_lock_irqsave，原子安全，不引入新的睡眠点。
 *
 * 盲区：模块加载之前就已启用 memory 的 cgroup 观测不到。那种情况下 +pids
 * 仍会被 rewrite 成 +memory 并拿到 -EFAULT（与加这道检查之前的行为一致），
 * 不会 panic。容器 cgroup 都是开机后创建的，不受这个盲区影响。
 */
#define CTL_MEM_MAX 16
static unsigned long ctl_mem_seen[CTL_MEM_MAX];
static int ctl_n_mem_seen;

static bool ctl_memory_seen(unsigned long cgrp)
{
	int i;
	bool found = false;
	unsigned long flags;

	if (!cgrp)
		return false;
	spin_lock_irqsave(&ctl_obs_lock, flags);
	for (i = 0; i < ctl_n_mem_seen; i++) {
		if (ctl_mem_seen[i] == cgrp) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&ctl_obs_lock, flags);
	return found;
}

static void ctl_note_memory(unsigned long cgrp)
{
	int i;
	unsigned long flags;

	if (!cgrp)
		return;
	spin_lock_irqsave(&ctl_obs_lock, flags);
	for (i = 0; i < ctl_n_mem_seen; i++)
		if (ctl_mem_seen[i] == cgrp)
			break;
	if (i == ctl_n_mem_seen && ctl_n_mem_seen < CTL_MEM_MAX)
		ctl_mem_seen[ctl_n_mem_seen++] = cgrp;
	spin_unlock_irqrestore(&ctl_obs_lock, flags);
}

static void ctl_forget_memory(unsigned long cgrp)
{
	int i, j;
	unsigned long flags;

	if (!cgrp)
		return;
	spin_lock_irqsave(&ctl_obs_lock, flags);
	for (i = 0; i < ctl_n_mem_seen; i++) {
		if (ctl_mem_seen[i] != cgrp)
			continue;
		for (j = i + 1; j < ctl_n_mem_seen; j++)
			ctl_mem_seen[j - 1] = ctl_mem_seen[j];
		ctl_n_mem_seen--;
		break;
	}
	spin_unlock_irqrestore(&ctl_obs_lock, flags);
}

/*
 * 在写 buffer 里找带 +/- 前缀的 name token。
 * 返回 1=启用, -1=禁用, 0=没提。token 边界规则与 ctl_blank_name 一致，
 * 避免把 "memoryfoo" 之类误判成 memory。裸名字不是合法输入（内核会
 * 自己回 -EINVAL），这里也不认。
 */
static int ctl_buf_token(const char *buf, size_t nbytes, const char *name)
{
	size_t nlen = strlen(name);
	size_t i;

	for (i = 0; i + nlen <= nbytes; i++) {
		size_t start = i, end = i + nlen;
		char sign;

		if (memcmp(buf + i, name, nlen) != 0)
			continue;
		if (end < nbytes && buf[end] != ' ' && buf[end] != '\n' &&
		    buf[end] != '\t' && buf[end] != '\0')
			continue;
		if (start == 0 || (buf[start - 1] != '+' &&
				   buf[start - 1] != '-'))
			continue;
		start--;
		sign = buf[start];
		return sign == '+' ? 1 : -1;
	}
	return 0;
}

static struct kprobe ctl_subtree_probe;

static int ctl_subtree_pre(struct kprobe *p, struct pt_regs *regs)
{
	char *buf = (char *)regs->regs[1];
	size_t nbytes = (size_t)regs->regs[2];
	struct kernfs_open_file *of = (struct kernfs_open_file *)regs->regs[0];
	unsigned long cgrp = 0;
	bool saw_pids = false;
	bool has_enable = false;
	size_t i;
	int j;

	atomic_inc(&ctl_n_subtree);

	if (!buf || !nbytes || nbytes > PAGE_SIZE)
		return 0;

	if (of && of->kn && of->kn->parent)
		cgrp = (unsigned long)of->kn->parent->priv;

	/*
	 * 记下本次写对 memory 的意图。用户自己写 +memory（不经我们的 rewrite）
	 * 也走这条路径，所以这是唯一能看到"谁把 memory 打开过"的地方。
	 * 只做原子标记，不碰 kernfs、不加可能睡眠的锁。
	 */
	switch (ctl_buf_token(buf, nbytes, "memory")) {
	case 1:  ctl_note_memory(cgrp);   break;
	case -1: ctl_forget_memory(cgrp); break;
	default: break;
	}

	for (i = 0; i + 4 <= nbytes; i++) {
		if (memcmp(buf + i, "pids", 4) != 0)
			continue;
		if (i > 0 && (buf[i - 1] == '+' || buf[i - 1] == '-')) {
			saw_pids = true;
			break;
		}
	}

	for (j = 0; j < ARRAY_SIZE(ctl_strip_names); j++)
		ctl_blank_name(buf, nbytes, ctl_strip_names[j]);

	for (i = 0; i < nbytes; i++) {
		if (buf[i] != ' ' && buf[i] != '\n' && buf[i] != '\t' &&
		    buf[i] != '\0') {
			has_enable = true;
			break;
		}
	}
	if (has_enable)
		return 0;

	/* 只剩 +pids 这类"我们发明的控制器" */
	if (!saw_pids)
		return 0;

	/* 已被翻译过（= 这个 cgroup 的 memory 已由我们启用）：再 +pids
	 * 就无事成功。清空 buffer，函数体 strstrip 得空串直接返回 0。 */
	if (cgrp && ctl_already_rewritten(cgrp)) {
		memset(buf, ' ', nbytes);
		return 0;
	}

	/* 用户先写过 +memory（不经我们）的 cgroup：memory 已启用，
	 * 再 rewrite 会重复 enable 得 EFAULT。查自己的观测表；不再走
	 * kernfs_find_and_get()，那是睡眠调用，这里不能做。 */
	if (cgrp && ctl_memory_seen(cgrp)) {
		memset(buf, ' ', nbytes);
		ctl_note_rewritten(cgrp);
		return 0;
	}

	/* 全局 buffer：写路径由 cgroup_mutex 串行，无需 per-CPU */
	memcpy(ctl_rw_buf, "+memory", 8);
	regs->regs[1] = (unsigned long)ctl_rw_buf;
	regs->regs[2] = 7;
	ctl_note_rewritten(cgrp);
	ctl_note_memory(cgrp);
	atomic_inc(&ctl_n_rewrite);

	return 0;
}

/* ---------------------------------------------------- B2 fork 拦截 --- */

static struct kprobe ctl_can_fork_probe;
static struct hk_inline ctl_can_fork_inline;
static bool ctl_can_fork_inline_live;

static struct hk_inline ctl_post_fork_inline;
static bool ctl_post_fork_inline_live;

static struct hk_inline ctl_exit_inline;
static bool ctl_exit_inline_live;

/*
 * inline 路由的 wrapper，只在**签名已确认**的版本编译。
 *
 * kprobe 的 pre_handler 只从 regs 取参数，天然跨版本；inline wrapper 必须
 * 逐字匹配原函数签名，签名一变就是错的参数。6.1 的 cgroup_can_fork 是
 * (child, kargs)，这里按它写；其它版本一律走 kprobe（见 ctl_route 说明）。
 */
/* 6.1 全系（含 6.1.138 这类 patchlevel 非 0 的 GKI）：
 * 必须用区间判断，写成 == KERNEL_VERSION(6,1,0) 在 6.1.138 上是**假**
 * （LINUX_VERSION_CODE 含 patchlevel），wrapper 会静默不编译、静默退回
 * kprobe —— 编译照样通过，只有看符号才发现的。
 * 签名（find_x7_kernel/kernel/cgroup/cgroup.c）：
 *   int cgroup_can_fork(struct task_struct *, struct kernel_clone_args *)
 *   void cgroup_post_fork(struct task_struct *, struct kernel_clone_args *)
 *   void cgroup_exit(struct task_struct *)
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && \
    LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0)
#define CTL_CAN_FORK_INLINE 1
typedef int (*ctl_can_fork_fn)(struct task_struct *, struct kernel_clone_args *);
typedef void (*ctl_post_fork_fn)(struct task_struct *, struct kernel_clone_args *);
typedef void (*ctl_exit_fn)(struct task_struct *);

static ctl_can_fork_fn ctl_can_fork_orig;
static ctl_post_fork_fn ctl_post_fork_orig;
static ctl_exit_fn ctl_exit_orig;

__nocfi noinline int ctl_can_fork_wrap(struct task_struct *child,
					      struct kernel_clone_args *kargs)
{
	struct cgroup *cgrp;

	atomic_inc(&ctl_n_fork);
	if (ctl_layout_ok) {
		/* 与 pre_handler 同：entry 时 child->cgroups 还没填，
		 * current 的 cgroup 就是 child 将继承的那个 */
		cgrp = ctl_task_dfl_cgrp(current);
		if (cgrp) {
			atomic_inc(&ctl_n_charged);
			if (pids_check(cgrp)) {
				atomic_inc(&ctl_n_refused);
				return -EAGAIN;
			}
		}
	}
	return ctl_can_fork_orig(child, kargs);
}

/* post_fork：记账 +1。pre_handler 在入口记账，wrapper 也先记账再调原函数 */
__nocfi noinline void ctl_post_fork_wrap(struct task_struct *child,
						struct kernel_clone_args *kargs)
{
	unsigned long v;
	struct cgroup *cgrp;

	if (ctl_layout_ok && kargs &&
	    ctl_read_ptr((unsigned long)kargs + ctl_kargs_cset_off, &v)) {
		cgrp = ctl_css_dfl_cgrp((struct css_set *)v);
		if (cgrp)
			pids_charge(cgrp, 1);
	}
	ctl_post_fork_orig(child, kargs);
}

/* exit：记账 -1，同样在调原函数之前 */
__nocfi noinline void ctl_exit_wrap(struct task_struct *tsk)
{
	struct cgroup *cgrp;

	if (ctl_layout_ok && tsk) {
		cgrp = ctl_task_dfl_cgrp(tsk);
		if (cgrp)
			pids_charge(cgrp, -1);
	}
	ctl_exit_orig(tsk);
}
#endif /* 6.1 */

static int ctl_can_fork_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct cgroup *cgrp;

	atomic_inc(&ctl_n_fork);

	if (!ctl_layout_ok)
		return 0;

	/* 6.1 的 cgroup_can_fork(child, kargs)：entry 时 kargs->cset 还没填好，
	 * 但 current 就是 fork 者，其 cgroup 就是 child 将继承的 cgroup */
	cgrp = ctl_task_dfl_cgrp(current);
	if (!cgrp)
		return 0;
	atomic_inc(&ctl_n_charged);
	if (!pids_check(cgrp))
		return 0;

	/* 超限：写 -EAGAIN 到 x0，pc 跳到 lr，函数体不执行 */
	atomic_inc(&ctl_n_refused);
	regs->regs[0] = (unsigned long)(-EAGAIN);
	regs->pc = regs->regs[30];	/* arm64: hk_regs_return 等价物 */
	return 1;
}

static struct kprobe ctl_fork_probe;

static int ctl_fork_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct kernel_clone_args *kargs =
		(struct kernel_clone_args *)regs->regs[1];
	unsigned long v;
	struct cgroup *cgrp;

	if (!ctl_layout_ok || !kargs)
		return 0;

	/* 6.12 注释同款：entry 时 child->cgroups 还没赋值，kargs->cset 是
	 * cgroup_can_fork() 内部已填好的值 */
	if (!ctl_read_ptr((unsigned long)kargs + ctl_kargs_cset_off, &v))
		return 0;

	cgrp = ctl_css_dfl_cgrp((struct css_set *)v);
	if (cgrp)
		pids_charge(cgrp, 1);
	return 0;
}

static struct kprobe ctl_exit_probe;

static int ctl_exit_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *tsk = (struct task_struct *)regs->regs[0];
	struct cgroup *cgrp;

	if (!ctl_layout_ok || !tsk)
		return 0;

	cgrp = ctl_task_dfl_cgrp(tsk);
	if (cgrp)
		pids_charge(cgrp, -1);
	return 0;
}

static struct kprobe ctl_rmdir_probe;

static int ctl_rmdir_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct kernfs_node *kn = (struct kernfs_node *)regs->regs[0];
	unsigned long v;

	atomic_inc(&ctl_n_rmdir);
	if (!kn)
		return 0;
	if (!ctl_read_ptr((unsigned long)kn + ctl_kn_priv_off, &v))
		return 0;

	/*
	 * [安全] 只置标记。kprobe 上下文里不能 xa_erase/kfree：
	 * erase 会让并发读方拿到的 p 立刻失效，而原实现连 kfree 都没有，
	 * 每条记录直接泄漏。真正的摘除/释放交给 pids_reap_work。
	 */
	rcu_read_lock();
	{
		struct pids_priv *cp = xa_load(&pids_xa, v);

		if (cp)
			atomic_set(&cp->dead, 1);
	}
	rcu_read_unlock();

	/*
	 * 观测表按 cgroup 指针索引，被删的 cgroup 必须清掉：不清的话指针
	 * 被复用后会假命中（新 cgroup 被当成"memory 已启用"，+pids 被静默
	 * 清空、限额不生效）。这里只动整数下标，原子安全。
	 */
	if (v) {
		ctl_forget_rewritten(v);
		ctl_forget_memory(v);
	}
	return 0;
}

/* ------------------------------------------------ dead 条目回收队列 --- */

/*
 * cgroup_rmdir 探针只置 dead 标记；这里周期性把标记过的条目摘掉，
 * drop cgroup 引用并按 RCU 安全释放。用工作队列而不是在 kprobe 里做，
 * 是因为 synchronize_rcu() 会睡眠。
 */
static struct delayed_work pids_reap_work;
static bool pids_reap_live;
#define PIDS_REAP_MS 1000

static void pids_reap_fn(struct work_struct *w)
{
	struct pids_priv *p;
	unsigned long idx;

	xa_for_each(&pids_xa, idx, p) {
		struct pids_priv *victim;

		if (!atomic_read(&p->dead))
			continue;
		mutex_lock(&pids_lock);
		/*
		 * 锁外的 dead 快检只是筛子，不能据此直接摘除：读到 1 到拿
		 * 锁之间，条目状态可能被改动——复用方（pids_max_write 全程
		 * 持 pids_lock）会把同一个条目的 dead 复位，另一条路径也可能
		 * 先摘掉它。所以拿锁后必须重验"idx 上仍是这个 p、且 dead 仍
		 * 为 1"才动手。与 droid_lkm_cpu 的 tick 回收（cpu_mod.c
		 * 拿锁后 xa_load(...)==p 才 erase）同一写法。
		 */
		if (xa_load(&pids_xa, idx) != p ||
		    !atomic_read(&p->dead)) {
			mutex_unlock(&pids_lock);
			continue;
		}
		victim = xa_erase(&pids_xa, idx);
		mutex_unlock(&pids_lock);
		if (victim)
			pids_free_entry(idx, victim);
	}
	schedule_delayed_work(&pids_reap_work, msecs_to_jiffies(PIDS_REAP_MS));
}

static void pids_start_reaper(void)
{
	INIT_DELAYED_WORK(&pids_reap_work, pids_reap_fn);
	pids_reap_live = true;
	schedule_delayed_work(&pids_reap_work, msecs_to_jiffies(PIDS_REAP_MS));
}

/* ------------------------------------------------------- B1 文件层 --- */

static u64 pids_max_read_u64(struct cgroup_subsys_state *css,
			     struct cftype *cft)
{
	struct cgroup *cgrp = css->cgroup;
	struct pids_priv *p;
	u64 v = 0;

	rcu_read_lock();
	p = pids_find(cgrp);
	if (p)
		v = (u64)atomic64_read(&p->limit);
	rcu_read_unlock();
	return v;
}

static ssize_t pids_max_write(struct kernfs_open_file *of, char *buf,
			      size_t nbytes, loff_t off)
{
	struct cgroup *cgrp = of->kn->parent->priv;
	char tmp[32];
	size_t i = 0, j = 0;
	s64 val;
	struct pids_priv *p;

	while (i < nbytes && j < sizeof(tmp) - 1 && buf[i] != '\n')
		tmp[j++] = buf[i++];
	tmp[j] = '\0';
	while (j > 0 && (tmp[j - 1] == ' ' || tmp[j - 1] == '\t'))
		tmp[--j] = '\0';

	if (strcmp(tmp, "max") == 0) {
		val = S64_MAX;
	} else {
		char *end;
		long v = simple_strtol(tmp, &end, 10);

		if (end == tmp)
			return -EINVAL;
		while (*end == ' ' || *end == '\t')
			end++;
		if (*end != '\0')
			return -EINVAL;
		val = (s64)v;
		if (val < 0)
			val = 0;
	}

	mutex_lock(&pids_lock);
	p = pids_find(cgrp);
	if (!p) {
		p = kzalloc(sizeof(*p), GFP_KERNEL);
		if (!p) {
			mutex_unlock(&pids_lock);
			return -ENOMEM;
		}
		atomic64_set(&p->limit, 0);
		atomic_set(&p->dead, 0);
		/* 抓住 cgroup：条目存活期间地址不会被复用，避免新容器
		 * 继承上个容器的限制 */
		pids_cgroup_get(cgrp);
		{
			struct pids_priv *old =
				xa_store(&pids_xa, (unsigned long)cgrp, p,
					 GFP_KERNEL);
			if (xa_is_err(old)) {
				int err = xa_err(old);

				pids_cgroup_put(cgrp);
				kfree(p);
				mutex_unlock(&pids_lock);
				return err;
			}
			if (old) {
				pids_cgroup_put(cgrp);
				kfree(p);
				p = old;
			}
		}
	}
	atomic64_set(&p->limit, val);
	atomic_set(&p->dead, 0);
	mutex_unlock(&pids_lock);
	return (ssize_t)nbytes;
}

static u64 pids_current_read_u64(struct cgroup_subsys_state *css,
				 struct cftype *cft)
{
	struct cgroup *cgrp = css->cgroup;
	struct pids_priv *p;
	u64 v = 0;

	rcu_read_lock();
	p = pids_find(cgrp);
	if (p)
		v = (u64)atomic64_read(&p->counter);
	rcu_read_unlock();
	return v;
}

static int pids_stats_show(struct seq_file *sf, void *v)
{
	seq_printf(sf,
		   "subtree=%d strip=%d rewrite=%d fork=%d charged=%d refused=%d "
		   "rmdir=%d layout=%d\n",
		   atomic_read(&ctl_n_subtree), atomic_read(&ctl_n_strip),
		   atomic_read(&ctl_n_rewrite),
		   atomic_read(&ctl_n_fork), atomic_read(&ctl_n_charged),
		   atomic_read(&ctl_n_refused),
		   atomic_read(&ctl_n_rmdir), (int)ctl_layout_ok);
	return 0;
}

static struct cftype pids_max_files[] = {
	{
		.name = "pids.max",
		.flags = CFTYPE_NO_PREFIX | CFTYPE_NOT_ON_ROOT,
		.read_u64 = pids_max_read_u64,
		.write = pids_max_write,
	},
	{
		.name = "pids.current",
		.flags = CFTYPE_NO_PREFIX | CFTYPE_NOT_ON_ROOT,
		.read_u64 = pids_current_read_u64,
	},
	{
		.name = "pids.stats",
		.flags = CFTYPE_NO_PREFIX | CFTYPE_NOT_ON_ROOT,
		.seq_show = pids_stats_show,
	},
	{},
};

/* ------------------------------------------------- 显示层（kretprobe）--- */

static struct kretprobe ctl_ctrl_show_krp;
static struct kretprobe ctl_cgroupstats_krp;

/* cgroup_controllers_show 返回后追加 "pids " */
static int ctl_ctrl_show_ret(struct kretprobe_instance *ri,
			     struct pt_regs *regs)
{
	struct seq_file *m;
	unsigned long mv;

	memcpy(&mv, ri->data, sizeof(mv));
	m = (struct seq_file *)mv;
	if (!m)
		return 0;
	/* 追加两个控制器名：pids（本模块）和 cpu（cpu 模块需要，
	 * Droidspaces 读 cgroup.controllers 判断 v2 路径） */
	seq_puts(m, "pids cpu\n");
	return 0;
}

static int ctl_ctrl_show_entry(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	unsigned long m = regs->regs[0];	/* seq_file* */

	memcpy(ri->data, &m, sizeof(m));
	return 0;
}

/* proc_cgroupstats_show 返回后追加一行 */
static int ctl_cgroupstats_ret(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct seq_file *m;
	unsigned long mv;

	memcpy(&mv, ri->data, sizeof(mv));
	m = (struct seq_file *)mv;
	if (!m)
		return 0;
	seq_printf(m, "pids\t0\t1\t1\n");
	return 0;
}

static int ctl_cgroupstats_entry(struct kretprobe_instance *ri,
				 struct pt_regs *regs)
{
	unsigned long m = regs->regs[0];

	memcpy(ri->data, &m, sizeof(m));
	return 0;
}

/* ------------------------------------------------- init/exit --- */

static struct cgroup_subsys *memory_ss;

static bool ctl_live_subtree;
static bool ctl_live_can_fork;
static bool ctl_live_fork;
static bool ctl_live_exit;
static bool ctl_live_rmdir;
static bool ctl_live_files;
/*
 * [5.10] cgroup_rm_cftypes 在 5.10 里存在但**没有导出**（EXPORT_SYMBOL_GPL
 * 是 6.1 才加的）。直接链接会让 insmod 报
 *   Unknown symbol cgroup_rm_cftypes
 * 整个模块装不上。改成运行时解析；解析不到时**不安装** CFTYPE，否则卸载
 * 时摘不掉，cgroup 子系统会留着指向已卸载模块的悬空指针（UAF）。
 */
static int (*p_cgroup_rm_cftypes)(struct cftype *cfts);
/* [TRIM] 6.12 等厂商内核未导出；未解析时不安装 cftype */
static int (*p_cgroup_add_dfl_cftypes)(struct cgroup_subsys *ss,
					struct cftype *cfts);
static bool ctl_live_display;

static void ctl_probe_one(struct kprobe *h, const char *sym,
			  kprobe_pre_handler_t pre, bool *live)
{
	int ret;

	h->symbol_name = sym;
	h->pre_handler = pre;
	ret = ctl_probe_register(h);
	if (ret) {
		pids_warn("probe %s failed: %d\n", sym, ret);
		return;
	}
	*live = true;
	pids_info("probed %s\n", sym);
}

static void ctl_unprobe(struct kprobe *h, bool live)
{
	if (live)
		ctl_probe_unregister(h);
}

/*
 * cgroup_can_fork 的安装：每次 fork 都命中，是唯一的热路径，所以优先 inline。
 *
 * route=0(auto)：inline 装不上就退回 kprobe
 * route=1       ：只用 inline，装不上就放弃（该 KMI 上限额不生效）
 * route=2       ：只用 kprobe（改动前行为）
 */
static void ctl_install_can_fork(void)
{
	int ret;

#ifdef CTL_CAN_FORK_INLINE
	if (ctl_route != 2) {
		ret = hk_inline_hook(&ctl_can_fork_inline, "cgroup_can_fork",
				     "ctl_can_fork_wrap");
		if (!ret) {
			ctl_can_fork_orig = (ctl_can_fork_fn)(unsigned long)ctl_can_fork_inline.orig;
			ctl_can_fork_inline_live = true;
			pids_info("cgroup_can_fork on the inline route\n");
			return;
		}
		pids_warn("cgroup_can_fork inline failed %d%s\n", ret,
			  ctl_route == 1 ? " (route=inline, giving up)"
					 : ", falling back to kprobe");
		if (ctl_route == 1)
			return;
	}
#endif
	ctl_probe_one(&ctl_can_fork_probe, "cgroup_can_fork",
		      ctl_can_fork_pre, &ctl_live_can_fork);
}

static void ctl_install_post_fork(void)
{
	int ret;

#ifdef CTL_CAN_FORK_INLINE
	if (ctl_route != 2) {
		ret = hk_inline_hook(&ctl_post_fork_inline, "cgroup_post_fork",
				     "ctl_post_fork_wrap");
		if (!ret) {
			ctl_post_fork_orig = (ctl_post_fork_fn)(unsigned long)ctl_post_fork_inline.orig;
			ctl_post_fork_inline_live = true;
			pids_info("cgroup_post_fork on the inline route\n");
			return;
		}
		pids_warn("cgroup_post_fork inline failed %d%s\n", ret,
			  ctl_route == 1 ? " (route=inline, giving up)"
					 : ", falling back to kprobe");
		if (ctl_route == 1)
			return;
	}
#endif
	ctl_probe_one(&ctl_fork_probe, "cgroup_post_fork",
		      ctl_fork_pre, &ctl_live_fork);
}

static void ctl_install_exit(void)
{
	int ret;

#ifdef CTL_CAN_FORK_INLINE
	if (ctl_route != 2) {
		ret = hk_inline_hook(&ctl_exit_inline, "cgroup_exit",
				     "ctl_exit_wrap");
		if (!ret) {
			ctl_exit_orig = (ctl_exit_fn)(unsigned long)ctl_exit_inline.orig;
			ctl_exit_inline_live = true;
			pids_info("cgroup_exit on the inline route\n");
			return;
		}
		pids_warn("cgroup_exit inline failed %d%s\n", ret,
			  ctl_route == 1 ? " (route=inline, giving up)"
					 : ", falling back to kprobe");
		if (ctl_route == 1)
			return;
	}
#endif
	ctl_probe_one(&ctl_exit_probe, "cgroup_exit", ctl_exit_pre,
		      &ctl_live_exit);
}

/* ------------------------------------------------ hk 引擎（inline 路由）---
 *
 * 引擎的 resolve 回调直接用 KallRecon —— 它已经能查任意符号。write 传 NULL，
 * 走内核自己的 aarch64_insn_patch_text（hk_write_kernel）：MTK 上模块自造的
 * fixmap 直写会 fault，内核原语不会（zram_list 已实机证明这条路径可用）。
 *
 * 只有 pids 链入引擎：inline 路由只给 cgroup_can_fork（pids 的执行层），
 * cpu 那边只有 cgroup_rmdir 一个冷路径探针，不背这几百 KB。
 */
unsigned int ctl_route = 0;
module_param_named(route, ctl_route, uint, 0444);
MODULE_PARM_DESC(ctl_route,
		 "0 auto (inline 优先, kprobe 兜底), 1 inline only, 2 kprobe only");

/*
 * 三星 RKP 用管理程序把内核正文设为只读，inline 原语的正文写在 EL2 fault，
 * 设备在还没来得及报告失败前就 watchdog 复位 —— auto 的"装不上再退回"在这里
 * 不成立，尝试本身就是复位。所以在装 inline 之前先探测 kdp_enable（三星专有
 * 符号），命中就把路由钉死到 kprobe（下断点，不写正文）。非三星内核解析不到
 * 该符号，什么都不改。显式 route=1 也会被盖掉：那在 RKP 上必然复位。
 */
static void ctl_route_guard_rkp(void)
{
	unsigned long addr = kallrecon_klp ? kallrecon_klp("kdp_enable") : 0;

	if (addr && *(bool *)addr && ctl_route != 2) {
		pids_info("Samsung RKP detected; pinning route to kprobe (was %u)\n",
			  ctl_route);
		ctl_route = 2;
	}
}

static unsigned long __nocfi ctl_hk_resolve_cb(const char *name)
{
	if (!kallrecon_klp)
		return 0;
	return kallrecon_klp(name);
}

int ctl_hk_init(void)
{
	static const struct hk_cfg cfg = {
		.resolve = ctl_hk_resolve_cb,
		.write = NULL,
	};
	int ret;

	ret = hk_init(&cfg);
	if (ret == -EALREADY)
		return 0;
	if (ret)
		pids_warn("hk_init failed: %d (route falls back to kprobe)\n",
			  ret);
	return ret;
}

void ctl_hk_exit(void)
{
	hk_exit();
}

static int __init droid_lkm_pids_init(void)
{
	unsigned long mem_ss_addr;
	int ret;

	/* KallRecon 初始化 */
	find_kallsyms_base();
	if (!klnum_val || !kallrecon_klp) {
		pids_err("kallsyms recovery failed\n");
		return -ENODATA;
	}

	/* hk 引擎：给 can_fork 提供 inline 路由。失败不致命 —— 路由会退回
	 * kprobe，限额功能照旧（只是每次 fork 多陷一次异常）。 */
	ctl_hk_init();

	/* memory 控制器：pids.max 挂在它上面 */
	mem_ss_addr = kallrecon_klp("memory_cgrp_subsys");
	if (!mem_ss_addr) {
		pids_err("memory_cgrp_subsys not found\n");
		return -ENODEV;
	}
	memory_ss = (struct cgroup_subsys *)mem_ss_addr;

	/*
	 * 5.10 里 cgroup_rm_cftypes 存在但没导出（6.1 才加 EXPORT_SYMBOL_GPL）。
	 * 解析不到就不安装 cftype，见声明处的注释。
	 */
	p_cgroup_rm_cftypes = (void *)kallrecon_klp("cgroup_rm_cftypes");
	p_cgroup_add_dfl_cftypes = (void *)kallrecon_klp("cgroup_add_dfl_cftypes");

	ctl_layout_init();

	/* dead 条目的回收队列（cgroup_rmdir 探针只置标记） */
	pids_start_reaper();

	/* B3：subtree_control 翻译，最先装 */
	ctl_probe_one(&ctl_subtree_probe, "cgroup_subtree_control_write",
		      ctl_subtree_pre, &ctl_live_subtree);

	/* B2：fork 拦截，只在布局校验通过时装。先按 RKP 把路由钉死，
	 * 否则 auto 会先试 inline，在三星上那一下就是复位。 */
	ctl_route_guard_rkp();
	if (ctl_layout_ok) {
		ctl_install_can_fork();
		ctl_install_post_fork();
		ctl_install_exit();
		ctl_probe_one(&ctl_rmdir_probe, "cgroup_rmdir", ctl_rmdir_pre,
			      &ctl_live_rmdir);
	} else {
		pids_warn("fork probe skipped: layout unverified, "
			  "limits will not be enforced\n");
	}

	/* B1：pids.max 文件 */
	if (!p_cgroup_rm_cftypes || !p_cgroup_add_dfl_cftypes) {
		pids_warn("cgroup_rm_cftypes/cgroup_add_dfl_cftypes unresolved; skipping cftypes\n"
			  "  (installing them without a working rm would leave a dangling cftype on unload)\n");
	} else {
		ret = p_cgroup_add_dfl_cftypes(memory_ss, pids_max_files);
		if (ret)
			pids_err("cgroup_add_dfl_cftypes failed: %d\n", ret);
		else
			ctl_live_files = true;
	}

	/* 显示层 */
	memset(&ctl_ctrl_show_krp, 0, sizeof(ctl_ctrl_show_krp));
	ctl_ctrl_show_krp.kp.symbol_name = "cgroup_controllers_show";
	ctl_ctrl_show_krp.entry_handler = ctl_ctrl_show_entry;
	ctl_ctrl_show_krp.handler = ctl_ctrl_show_ret;
	ctl_ctrl_show_krp.maxactive = 16;
	ctl_ctrl_show_krp.data_size = sizeof(void *);

	memset(&ctl_cgroupstats_krp, 0, sizeof(ctl_cgroupstats_krp));
	ctl_cgroupstats_krp.kp.symbol_name = "proc_cgroupstats_show";
	ctl_cgroupstats_krp.entry_handler = ctl_cgroupstats_entry;
	ctl_cgroupstats_krp.handler = ctl_cgroupstats_ret;
	ctl_cgroupstats_krp.maxactive = 16;
	ctl_cgroupstats_krp.data_size = sizeof(void *);

	if (!ctl_kretprobe_register(&ctl_ctrl_show_krp) &&
	    !ctl_kretprobe_register(&ctl_cgroupstats_krp)) {
		ctl_live_display = true;
		pids_info("display hooks installed\n");
	} else {
		pids_warn("display hooks failed\n");
		ctl_kretprobe_unregister(&ctl_ctrl_show_krp);
		ctl_kretprobe_unregister(&ctl_cgroupstats_krp);
	}

	if (ctl_live_can_fork && ctl_live_fork && ctl_live_exit &&
	    ctl_live_files)
		pids_info("pids limit enforcement active "
			  "(emulated pids controller)\n");
	else
		pids_warn("pids limit enforcement incomplete: "
			  "fork=%d post=%d exit=%d pids.max=%d subtree=%d "
			  "rmdir=%d display=%d\n",
			  ctl_live_can_fork, ctl_live_fork, ctl_live_exit,
			  ctl_live_files, ctl_live_subtree, ctl_live_rmdir,
			  ctl_live_display);

	return 0;
}

static void __exit droid_lkm_pids_exit(void)
{
	struct pids_priv *p;
	unsigned long idx;

	if (pids_reap_live) {
		cancel_delayed_work_sync(&pids_reap_work);
		pids_reap_live = false;
	}
	if (ctl_live_display) {
		ctl_kretprobe_unregister(&ctl_ctrl_show_krp);
		ctl_kretprobe_unregister(&ctl_cgroupstats_krp);
	}
	if (ctl_live_files)
		p_cgroup_rm_cftypes(pids_max_files);
	ctl_unprobe(&ctl_rmdir_probe, ctl_live_rmdir);
	if (ctl_exit_inline_live)
		hk_inline_unhook(&ctl_exit_inline);
	ctl_unprobe(&ctl_exit_probe, ctl_live_exit);
	if (ctl_post_fork_inline_live)
		hk_inline_unhook(&ctl_post_fork_inline);
	ctl_unprobe(&ctl_fork_probe, ctl_live_fork);
	if (ctl_can_fork_inline_live)
		hk_inline_unhook(&ctl_can_fork_inline);
	ctl_unprobe(&ctl_can_fork_probe, ctl_live_can_fork);
	ctl_unprobe(&ctl_subtree_probe, ctl_live_subtree);

	/* 逐个摘除并释放：必须 drop 持有的 cgroup 引用 */
	{
		struct pids_priv *victim;

		xa_for_each(&pids_xa, idx, p) {
			mutex_lock(&pids_lock);
			victim = xa_erase(&pids_xa, idx);
			mutex_unlock(&pids_lock);
			if (victim)
				pids_free_entry(idx, victim);
		}
	}
	xa_destroy(&pids_xa);
	ctl_hk_exit();
	pids_info("unloaded\n");
}

module_init(droid_lkm_pids_init);
module_exit(droid_lkm_pids_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("emulated pids controller for a kernel built without CONFIG_CGROUP_PIDS");
MODULE_AUTHOR("dere3046 (6.12), ported to 6.1 by misaka5202");
