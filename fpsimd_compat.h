// SPDX-License-Identifier: GPL-2.0-only
#ifndef DFM_FPSIMD_COMPAT_H
#define DFM_FPSIMD_COMPAT_H

#include <linux/errno.h>
#include <linux/thread_info.h>
#include <linux/types.h>
#include <asm/fpsimd.h>

#ifdef CONFIG_KERNEL_MODE_NEON
#include <asm/neon.h>
#include <asm/simd.h>
#endif

/*
 * Save/restore the task's live FP/SIMD registers inside kernel_neon_begin/end.
 * The translation unit is built with -mgeneral-regs-only. Newer Clang rejects
 * bare "fpcr"/"fpsr" there, so use their architectural MSR/MRS encodings.
 * The .arch_extension directive only covers the explicit q-register accesses;
 * the compiler still never allocates an FP register in this file.
 */

struct dfm_ksimd_context {
#ifdef scoped_ksimd
	struct user_fpsimd_state state;
#else
	char unused;
#endif
};

static __always_inline u32 dfm_read_fpcr_encoded(void)
{
	u64 value;

	asm volatile("mrs %0, s3_3_c4_c4_0" : "=r" (value));
	return (u32)value;
}

static __always_inline u32 dfm_read_fpsr_encoded(void)
{
	u64 value;

	asm volatile("mrs %0, s3_3_c4_c4_1" : "=r" (value));
	return (u32)value;
}

static __always_inline void dfm_write_fpcr_encoded(u32 value)
{
	asm volatile("msr s3_3_c4_c4_0, %0"
		     : : "r" ((u64)value) : "memory");
}

static __always_inline void dfm_write_fpsr_encoded(u32 value)
{
	asm volatile("msr s3_3_c4_c4_1, %0"
		     : : "r" ((u64)value) : "memory");
}

static __always_inline void dfm_save_simd_registers(struct user_fpsimd_state *out)
{
	asm volatile(
		".arch_extension fp\n\t"
		"stp q0, q1, [%0, #0]\n\t"
		"stp q2, q3, [%0, #32]\n\t"
		"stp q4, q5, [%0, #64]\n\t"
		"stp q6, q7, [%0, #96]\n\t"
		"stp q8, q9, [%0, #128]\n\t"
		"stp q10, q11, [%0, #160]\n\t"
		"stp q12, q13, [%0, #192]\n\t"
		"stp q14, q15, [%0, #224]\n\t"
		"stp q16, q17, [%0, #256]\n\t"
		"stp q18, q19, [%0, #288]\n\t"
		"stp q20, q21, [%0, #320]\n\t"
		"stp q22, q23, [%0, #352]\n\t"
		"stp q24, q25, [%0, #384]\n\t"
		"stp q26, q27, [%0, #416]\n\t"
		"stp q28, q29, [%0, #448]\n\t"
		"stp q30, q31, [%0, #480]\n\t"
		: : "r" (&out->vregs[0]) : "memory");
	out->fpcr = dfm_read_fpcr_encoded();
	out->fpsr = dfm_read_fpsr_encoded();
}

static __always_inline void dfm_load_simd_registers(
	const struct user_fpsimd_state *in)
{
	dfm_write_fpcr_encoded(in->fpcr);
	dfm_write_fpsr_encoded(in->fpsr);
	asm volatile(
		".arch_extension fp\n\t"
		"ldp q0, q1, [%0, #0]\n\t"
		"ldp q2, q3, [%0, #32]\n\t"
		"ldp q4, q5, [%0, #64]\n\t"
		"ldp q6, q7, [%0, #96]\n\t"
		"ldp q8, q9, [%0, #128]\n\t"
		"ldp q10, q11, [%0, #160]\n\t"
		"ldp q12, q13, [%0, #192]\n\t"
		"ldp q14, q15, [%0, #224]\n\t"
		"ldp q16, q17, [%0, #256]\n\t"
		"ldp q18, q19, [%0, #288]\n\t"
		"ldp q20, q21, [%0, #320]\n\t"
		"ldp q22, q23, [%0, #352]\n\t"
		"ldp q24, q25, [%0, #384]\n\t"
		"ldp q26, q27, [%0, #416]\n\t"
		"ldp q28, q29, [%0, #448]\n\t"
		"ldp q30, q31, [%0, #480]\n\t"
		: : "r" (&in->vregs[0]) : "memory");
}

/*
 * 6.18+ passes a caller-owned save area to kernel_neon_begin(); older kernels
 * take no argument. scoped_ksimd is exposed only by the new API.
 */
static __always_inline int dfm_ksimd_begin(struct dfm_ksimd_context *ctx)
{
#ifdef CONFIG_KERNEL_MODE_NEON
	if (!system_supports_fpsimd() || !may_use_simd())
		return -EOPNOTSUPP;
#ifdef scoped_ksimd
	kernel_neon_begin(&ctx->state);
#else
	(void)ctx;
	kernel_neon_begin();
#endif
	return 0;
#else
	(void)ctx;
	return -EOPNOTSUPP;
#endif
}

static __always_inline void dfm_ksimd_end(struct dfm_ksimd_context *ctx)
{
#ifdef CONFIG_KERNEL_MODE_NEON
#ifdef scoped_ksimd
	kernel_neon_end(&ctx->state);
#else
	(void)ctx;
	kernel_neon_end();
#endif
#else
	(void)ctx;
#endif
}

/* The live-register fallback needs the kernel-mode NEON scope. */
static __always_inline bool dfm_fpsimd_fallback_ready(void)
{
#ifdef CONFIG_KERNEL_MODE_NEON
	return true;
#else
	return false;
#endif
}

/*
 * Read a live task's low-128-bit FPSIMD view. The caller must be in task
 * context with its registers loaded; a foreign CPU view is not a valid source.
 */
static __always_inline int dfm_read_live_fpsimd(struct user_fpsimd_state *out)
{
#ifdef CONFIG_KERNEL_MODE_NEON
	struct dfm_ksimd_context ctx;
	int ret;

	if (test_thread_flag(TIF_FOREIGN_FPSTATE))
		return -EAGAIN;
	ret = dfm_ksimd_begin(&ctx);
	if (ret)
		return ret;
	dfm_save_simd_registers(out);
	dfm_ksimd_end(&ctx);
	return 0;
#else
	(void)out;
	return -EOPNOTSUPP;
#endif
}

#endif /* DFM_FPSIMD_COMPAT_H */
