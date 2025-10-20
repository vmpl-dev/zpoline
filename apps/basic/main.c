// 基于 eglibc 补丁思路：
// - 若当前处于 ring0（Dune 模式），通过 vmcall 转发系统调用
// - 否则（ring3 普通模式），直接执行原生 syscall 指令

#include <stdio.h>

typedef long (*syscall_fn_t)(long, long, long, long, long, long, long);

static syscall_fn_t next_sys_call = NULL;

static inline long do_vmcall_raw(long n, long a1, long a2, long a3,
                                  long a4, long a5, long a6)
{
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    register long r9  __asm__("r9")  = a6;
    long ret;
    __asm__ __volatile__(
        "vmcall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static long hook_function(long a1, long a2, long a3,
			  long a4, long a5, long a6,
			  long a7)
{
    // a1: syscall number
    unsigned short cs;
    __asm__ __volatile__("mov %%cs, %0" : "=r"(cs));
    // ring = CS & 3
    if (((cs & 3) == 0)) {
		// 在 ring0（Dune 模式）下，通过 vmcall 转发
		register long r10 __asm__("r10") = a4;
		register long r8  __asm__("r8")  = a5;
		register long r9  __asm__("r9")  = a6;
		long ret;
		__asm__ __volatile__(
			"vmcall"
			: "=a"(ret)
			: "a"(a1), "D"(a2), "S"(a3), "d"(a4), "r"(r10), "r"(r8), "r"(r9)
			: "rcx", "r11", "memory");
		return ret;
    }

    // 在 ring3 下，直接执行原生 syscall 指令
    return next_sys_call(a1, a2, a3, a4, a5, a6, a7);
}

int __hook_init(long placeholder __attribute__((unused)),
		void *sys_call_hook_ptr)
{
	next_sys_call = *((syscall_fn_t *) sys_call_hook_ptr);
	*((syscall_fn_t *) sys_call_hook_ptr) = hook_function;

	return 0;
}
