// SPDX-License-Identifier: GPL-2.0
/*
 * ip6t_nat_shim.c - 用运行时地址调用内核未导出的 9 个函数。
 *
 * 地址由加载脚本从 /proc/kallsyms 读出后作为模块参数传入（KASLR 每次开机变化）。
 * 所有 wrapper 标 __nocfi，避免 KCFI 对间接调用做类型校验。
 * 地址为 0 时返回优雅失败值，不会跳转到 0。
 */

#include <linux/version.h>
#include <linux/module.h>
#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv6.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_nat.h>
#include "kallrecon/core.h"

static unsigned long a_alloc_initial_table;
static unsigned long a_register_table;
static unsigned long a_unregister_table_exit;
static unsigned long a_do_table;
static unsigned long a_find_table;
static unsigned long a_register_template;
static unsigned long a_unregister_template;
static unsigned long a_nat_reg_fn;
static unsigned long a_nat_unreg_fn;

module_param_named(addr_ip6t_alloc_initial_table, a_alloc_initial_table, ulong, 0444);
module_param_named(addr_ip6t_register_table, a_register_table, ulong, 0444);
module_param_named(addr_ip6t_unregister_table_exit, a_unregister_table_exit, ulong, 0444);
module_param_named(addr_ip6t_do_table, a_do_table, ulong, 0444);
module_param_named(addr_xt_find_table, a_find_table, ulong, 0444);
module_param_named(addr_xt_register_template, a_register_template, ulong, 0444);
module_param_named(addr_xt_unregister_template, a_unregister_template, ulong, 0444);
module_param_named(addr_nf_nat_ipv6_register_fn, a_nat_reg_fn, ulong, 0444);
module_param_named(addr_nf_nat_ipv6_unregister_fn, a_nat_unreg_fn, ulong, 0444);

static bool nat_warned;

/*
 * 自解析: 参数没给地址时，模块自己在 init 里从内核 kallsyms 表查。
 * 不读 /proc/kallsyms（kptr_restrict=2 时内核态读也是 0），
 * 而是用 KallRecon 恢复内核自己的 kallsyms_lookup_name 再按名字查。
 */
int __init droid_nat_shim_resolve(void)
{
	static const struct {
		const char *name;
		unsigned long *slot;
		bool req;	/* 缺了就不能工作的符号 */
	} syms[] = {
		{ "ip6t_alloc_initial_table",  &a_alloc_initial_table, true  },
		{ "ip6t_register_table",       &a_register_table,      true  },
		{ "ip6t_do_table",             &a_do_table,            true  },
		{ "xt_register_template",      &a_register_template,   true  },
		{ "nf_nat_ipv6_register_fn",   &a_nat_reg_fn,          true  },
		{ "ip6t_unregister_table_exit",&a_unregister_table_exit, false },
		{ "xt_find_table",             &a_find_table,          false },
		{ "xt_unregister_template",    &a_unregister_template, false },
		{ "nf_nat_ipv6_unregister_fn", &a_nat_unreg_fn,        false },
	};
	int i, miss = 0, hard = 0;

	find_kallsyms_base();
	if (!kallrecon_klp) {
		pr_err("[ip6t-nat-shim] kallsyms recovery failed\n");
		return -ENODATA;
	}

	for (i = 0; i < (int)ARRAY_SIZE(syms); i++) {
		if (!*syms[i].slot)
			*syms[i].slot = kallrecon_klp(syms[i].name);
		if (!*syms[i].slot) {
			pr_warn("[ip6t-nat-shim] unresolved: %s (%s)\n",
				syms[i].name, syms[i].req ? "required" : "optional");
			miss++;
			if (syms[i].req)
				hard++;
		}
	}

	pr_info("[ip6t-nat-shim] self-resolved %d/%zu symbols%s\n",
		(int)ARRAY_SIZE(syms) - miss, ARRAY_SIZE(syms),
		hard ? " (required missing)" : "");
	return hard ? -ENOENT : 0;
}

static void nat_warn_once(const char *n)
{
	if (!nat_warned) {
		nat_warned = true;
		pr_warn("[ip6t-nat-shim] missing runtime address for %s; "
			"pass addr_%s=<kallsyms addr>\n", n, n);
	}
}

void *__nocfi droid_nat_ip6t_alloc_initial_table(const struct xt_table *t)
{
	typeof(&ip6t_alloc_initial_table) fn = (void *)a_alloc_initial_table;

	if (unlikely(!fn)) {
		nat_warn_once("ip6t_alloc_initial_table");
		return NULL;
	}
	return fn(t);
}

/*
 * ip6t_register_table 的形状在两个区间不同:
 *
 *   <=5.10: int ip6t_register_table(net, table, repl, ops,
 *                                   struct xt_table **res)
 *   5.15+ : int ip6t_register_table(net, table, repl, ops)
 *
 * core.c 用 #if 分别调用正确的形状, 所以这里的定义也只保留当前内核需要
 * 的那一个 —— 上面的 #define 已把内核头的声明改成这个名字, 定义必须和它
 * 完全一致, 否则宏展开处直接类型不符。
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
int __nocfi droid_nat_ip6t_register_table(struct net *net,
					  const struct xt_table *table,
					  const struct ip6t_replace *repl,
					  const struct nf_hook_ops *ops)
{
	int (*fn)(struct net *, const struct xt_table *,
		  const struct ip6t_replace *, const struct nf_hook_ops *);

	if (unlikely(!a_register_table)) {
		nat_warn_once("ip6t_register_table");
		return -ENOSYS;
	}
	fn = (int (*)(struct net *, const struct xt_table *,
		      const struct ip6t_replace *,
		      const struct nf_hook_ops *))a_register_table;
	return fn(net, table, repl, ops);
}
#else
int __nocfi droid_nat_ip6t_register_table(struct net *net,
					  const struct xt_table *table,
					  const struct ip6t_replace *repl,
					  const struct nf_hook_ops *ops,
					  struct xt_table **res)
{
	int (*fn)(struct net *, const struct xt_table *,
		  const struct ip6t_replace *, const struct nf_hook_ops *,
		  struct xt_table **);

	if (unlikely(!a_register_table)) {
		nat_warn_once("ip6t_register_table");
		return -ENOSYS;
	}
	fn = (int (*)(struct net *, const struct xt_table *,
		      const struct ip6t_replace *, const struct nf_hook_ops *,
		      struct xt_table **))a_register_table;
	return fn(net, table, repl, ops, res);
}
#endif

/*
 * ip6t_unregister_table_exit 的参数也变了:
 *   <=5.10: (struct net *, struct xt_table *)
 *   5.15+ : (struct net *, const char *)
 * 老内核上 core.c 传的是 name, 这里查成 table 再调。
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
void __nocfi droid_nat_ip6t_unregister_table_exit(struct net *net,
						  const char *name)
{
	void (*fn)(struct net *, const char *);

	if (unlikely(!a_unregister_table_exit)) {
		nat_warn_once("ip6t_unregister_table_exit");
		return;
	}
	fn = (void (*)(struct net *, const char *))a_unregister_table_exit;
	fn(net, name);
}
#else
void __nocfi droid_nat_ip6t_unregister_table_exit(struct net *net,
						  const char *name)
{
	void (*fn)(struct net *, struct xt_table *);
	struct xt_table *table = net->ipv6.ip6table_nat;

	if (unlikely(!a_unregister_table_exit)) {
		nat_warn_once("ip6t_unregister_table_exit");
		return;
	}
	fn = (void (*)(struct net *, struct xt_table *))a_unregister_table_exit;
	if (table) {
		fn(net, table);
		net->ipv6.ip6table_nat = NULL;
	}
}

/*
 * 5.10 专用: core.c 已经拿着 xt_table* 时直接走这个, 不再按 name 查找。
 * 名字不带 ip6t_ 前缀, 所以不受 #define 影响, 也就没有声明冲突。
 */
void __nocfi droid_nat_ip6t_unregister_table_exit_tbl(struct net *net,
						      struct xt_table *table)
{
	void (*fn)(struct net *, struct xt_table *);

	if (unlikely(!a_unregister_table_exit)) {
		nat_warn_once("ip6t_unregister_table_exit");
		return;
	}
	if (!table)
		return;
	fn = (void (*)(struct net *, struct xt_table *))a_unregister_table_exit;
	fn(net, table);
	if (net->ipv6.ip6table_nat == table)
		net->ipv6.ip6table_nat = NULL;
}
#endif

/*
 * ip6t_do_table 的签名随内核版本变化。上面 #define 已把内核头里的声明改名到
 * droid_nat_ip6t_do_table, 所以这里的定义必须和**当前内核**的签名完全一致,
 * 否则编译器会在宏展开处报类型不匹配。
 *
 *   6.1+  : (void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
 *   <=5.15: (struct sk_buff *skb, const struct nf_hook_state *state,
 *            struct xt_table *table)
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
unsigned int __nocfi droid_nat_ip6t_do_table(void *priv, struct sk_buff *skb,
					     const struct nf_hook_state *state)
{
	typeof(&ip6t_do_table) fn = (void *)a_do_table;

	if (unlikely(!fn)) {
		nat_warn_once("ip6t_do_table");
		return NF_ACCEPT;	/* 无法处理时放行，不丢包 */
	}
	return fn(priv, skb, state);
}
#else
unsigned int __nocfi droid_nat_ip6t_do_table(struct sk_buff *skb,
					     const struct nf_hook_state *state,
					     struct xt_table *table)
{
	typeof(&ip6t_do_table) fn = (void *)a_do_table;

	if (unlikely(!fn)) {
		nat_warn_once("ip6t_do_table");
		return NF_ACCEPT;
	}
	return fn(skb, state, table);
}

/*
 * 老内核上 nf_hookfn 已经是 (void *priv, skb, state), 但真实 ip6t_do_table
 * 要的是 (skb, state, table)。priv 里放的就是那个 xt_table, 取出来传下去。
 *
 * 这段必须留在 #else 里: 新版内核的 droid_nat_ip6t_do_table 是
 * (priv, skb, state), 在这里按 (skb, state, table) 调用会直接类型不符。
 */
unsigned int __nocfi droid_nat_ip6t_do_table_legacy(void *priv,
						    struct sk_buff *skb,
						    const struct nf_hook_state *state)
{
	/* a_do_table 是 unsigned long 形态的运行时地址, 先转成函数指针 */
	unsigned int (*fn)(struct sk_buff *, const struct nf_hook_state *,
	                   struct xt_table *) =
		(unsigned int (*)(struct sk_buff *,
		                  const struct nf_hook_state *,
		                  struct xt_table *))a_do_table;

	if (unlikely(!fn)) {
		nat_warn_once("ip6t_do_table");
		return NF_ACCEPT;
	}
	return fn(skb, state, (struct xt_table *)priv);
}
#endif

/*
 * xt_find_table 同样是 5.15 才有的对外符号 (5.10 只有 xt_find_table_lock,
 * 且未导出)。5.10 上 core.c 直接从 net->ipv6.ip6table_nat 取表, 不用这个
 * shim —— 连带 unregister 的 5.10 分支也改成读那个字段。
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
struct xt_table *__nocfi droid_nat_xt_find_table(struct net *net, u8 af,
						 const char *name)
{
	typeof(&xt_find_table) fn = (void *)a_find_table;

	if (unlikely(!fn)) {
		nat_warn_once("xt_find_table");
		return NULL;
	}
	return fn(net, af, name);
}
#endif

/*
 * 5.10 完全没有 xt_register_template 这一对 API (内核在 5.15 才引入
 * template 机制), 它的头文件里也就没有声明 —— 于是 typeof(&xt_...)
 * 在这里无法成立。core.c 对应位置用 #if 走了 init_net 直建表的老路径,
 * 所以这段只在 5.15+ 参与编译。
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
int __nocfi droid_nat_xt_register_template(const struct xt_table *t,
					   int (*table_init)(struct net *net))
{
	int (*fn)(const struct xt_table *, int (*)(struct net *));

	if (unlikely(!a_register_template)) {
		nat_warn_once("xt_register_template");
		return -ENOSYS;
	}
	fn = (int (*)(const struct xt_table *,
		      int (*)(struct net *)))a_register_template;
	return fn(t, table_init);
}

void __nocfi droid_nat_xt_unregister_template(const struct xt_table *t)
{
	void (*fn)(const struct xt_table *);

	if (unlikely(!a_unregister_template)) {
		nat_warn_once("xt_unregister_template");
		return;
	}
	fn = (void (*)(const struct xt_table *))a_unregister_template;
	fn(t);
}
#endif

int __nocfi droid_nat_nf_nat_ipv6_register_fn(struct net *net,
					      const struct nf_hook_ops *ops)
{
	typeof(&nf_nat_ipv6_register_fn) fn = (void *)a_nat_reg_fn;

	if (unlikely(!fn)) {
		nat_warn_once("nf_nat_ipv6_register_fn");
		return -ENOSYS;
	}
	return fn(net, ops);
}

void __nocfi droid_nat_nf_nat_ipv6_unregister_fn(struct net *net,
						 const struct nf_hook_ops *ops)
{
	typeof(&nf_nat_ipv6_unregister_fn) fn = (void *)a_nat_unreg_fn;

	if (unlikely(!fn)) {
		nat_warn_once("nf_nat_ipv6_unregister_fn");
		return;
	}
	fn(net, ops);
}
