// SPDX-License-Identifier: GPL-2.0-only
/*
 * core.c
 *
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/version.h>
#include "core.h"
#include "ks_dbg.h"
#include "access.h"
#include "discover.h"
#include "fastboot.h"
#include "hint.h"

unsigned long sprint_addr;
unsigned long kernel_base;
unsigned long klbase_addr;
unsigned long klbase_val;
unsigned long kloffs_addr;
unsigned long klindex_addr;
unsigned long klseqs_addr;
int klseqs_stride = 3;
unsigned int  klnum_val;
unsigned long klmarks_addr;
unsigned long kltable_addr;
unsigned long klnames_addr;
unsigned long klnum_addr;

enum layout_v kl_layout = LAYOUT_V2;
int is_v1_layout;

unsigned long (*kallrecon_klp)(const char *name);
#ifdef KALLRECON_MODULE_LOOKUP
unsigned long (*kallrecon_module_klp)(const char *name); /* experimental, may be unstable */
#endif

static DEFINE_MUTEX(ks_lock);
static int ks_done;

/*
 * Scan-free resolver. The discover path below reconstructs the kallsyms
 * tables by reading kernel memory directly. On a kernel whose hypervisor
 * write- and read-protects parts of the kernel image (Samsung uH/RKP at
 * EL2), a read that lands on a stage-2 protected page traps into EL2 and
 * does not return; copy_from_kernel_nofault only fixes up EL1 faults, so
 * the core hangs there (observed as an all-core hardlockup/watchdog reset
 * on a Galaxy S24 the moment a KallRecon module was insmod'd).
 *
 * Prefer the kernel's own symbol resolver instead: a throwaway kretprobe
 * resolves @symbol_name into kp.addr through the in-kernel table walker,
 * with no raw memory scan on our side. This mirrors the resolver the
 * namespace module (lkm4ctr) already uses successfully on this exact
 * device. kr_real_klp is the resolved kallsyms_lookup_name, reused for
 * every later lookup so only one probe is ever armed.
 */
int kr_scanless;
static unsigned long (*kr_real_klp)(const char *name);

static int kr_kret_noop(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	(void)ri;
	(void)regs;
	return 0;
}

static unsigned long kr_kretprobe_addr(const char *name)
{
	struct kretprobe rp;
	unsigned long addr;
	int ret;

	memset(&rp, 0, sizeof(rp));
	rp.kp.symbol_name = name;
	rp.handler = kr_kret_noop;
	rp.maxactive = 1;

	/* register_kretprobe() fills kp.addr from symbol_name before it can
	 * reject a non-probeable target, so the address is valid even on
	 * error. Only unregister when it actually armed. */
	ret = register_kretprobe(&rp);
	addr = (unsigned long)rp.kp.addr;
	if (ret >= 0)
		unregister_kretprobe(&rp);
	return addr;
}

static unsigned long kr_direct_resolve(const char *name)
{
	unsigned long a = 0;

	if (kr_real_klp)
		a = kr_real_klp(name);
	if (!a)
		a = kr_kretprobe_addr(name);
	return a;
}

static bool kr_bootstrap_scanless(void)
{
	unsigned long addr;

	if (kr_real_klp)
		return true;
	addr = kr_kretprobe_addr("kallsyms_lookup_name");
	if (!addr)
		return false;
	kr_real_klp = (unsigned long (*)(const char *))addr;
	return true;
}

static int ks_layout_ready(void)
{
	return kloffs_addr && klnames_addr && klnum_val;
}

static int ks_discover_once(void)
{
	if (!kr_discover_layout())
		return 0;
	if (!ks_layout_ready())
		kr_fail_set(KALLRECON_NO_LAYOUT);
	return 1;
}

static void ks_resolve_klp(void)
{
	unsigned long addr = 0;

#ifdef KALLRECON_FAST_BOOT
	/* only linear (no seqs) kernels need the walk, the seqs
	 * lookup is a fast binary search, KALLRECON_FAST_BOOT_ALL
	 * skips the seqs check */
	if (KALLRECON_FAST_BOOT_ALL || !klseqs_addr) {
		addr = fast_find_klp();
		ks_dbg("[kallrecon] fast boot: %s\n", addr ? "hit" : "miss");
	}
#endif
	if (!addr)
		addr = kallsyms_name_to_addr("kallsyms_lookup_name");
	if (addr)
		kallrecon_klp = (unsigned long (*)(const char *))addr;

#ifdef KALLRECON_MODULE_LOOKUP
	if (!kallrecon_module_klp) {
		unsigned long maddr =
			kallsyms_name_to_addr("module_kallsyms_lookup_name");

		if (maddr)
			kallrecon_module_klp =
				(unsigned long (*)(const char *))maddr;
	}
#endif
}

void find_kallsyms_base(void)
{
	mutex_lock(&ks_lock);
	if (!ks_done) {
		/* Try the scan-free kprobe resolver first. If it works we
		 * never touch the memory scanner, which is what hangs at EL2
		 * on uH/RKP kernels. */
		if (kr_bootstrap_scanless()) {
			kallrecon_klp = kr_direct_resolve;
			kr_scanless = 1;
			ks_done = 1;
			mutex_unlock(&ks_lock);
			return;
		}
		kr_discover_reset();
		if (ks_discover_once()) {
			ks_done = 1;
			if (ks_layout_ready())
				ks_resolve_klp();
		}
	}
	mutex_unlock(&ks_lock);
}

int kallrecon_retry(void)
{
	int ready;

	mutex_lock(&ks_lock);
	if (kr_scanless || kr_bootstrap_scanless()) {
		/* scan-free mode: never fall into the memory scanner */
		if (!kallrecon_klp)
			kallrecon_klp = kr_direct_resolve;
		kr_scanless = 1;
		ks_done = 1;
		ready = kallrecon_klp != NULL;
		mutex_unlock(&ks_lock);
		return ready;
	}
	if (!ks_layout_ready()) {
		kr_discover_reset();
		if (!ks_discover_once()) {
			mutex_unlock(&ks_lock);
			return 0;
		}
		ks_done = 1;
	}
	if (ks_layout_ready() && !kallrecon_klp)
		ks_resolve_klp();
	ready = kallrecon_klp != NULL;
	mutex_unlock(&ks_lock);
	return ready;
}
