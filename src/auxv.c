#define _GNU_SOURCE
#include <assert.h>
#include <sys/types.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <stdint.h>
#include <string.h>
#include <link.h>
#include "relf.h"
#include "librunt_private.h"

/* TODO: using prctl it is possible to move these, so we should really
 * trap that and update accordingly. Do we need to cache them at all?
 * Probably yes. Some but not all can be read via /proc/self/stat, and
 * the cost of reading that is non-trivial. */

const char *__auxv_asciiz_start __attribute__((visibility("protected")));
const char *__auxv_asciiz_end __attribute__((visibility("protected")));

const char **__env_vector_start __attribute__((visibility("protected")));
const char **__env_vector_terminator __attribute__((visibility("protected")));

const char **__arg_vector_start __attribute__((visibility("protected")));
const char **__arg_vector_terminator __attribute__((visibility("protected")));

ElfW(auxv_t) *__aux_vector_start __attribute__((visibility("protected")));
ElfW(auxv_t) *__aux_vector_terminator __attribute__((visibility("protected")));

intptr_t *__auxv_program_argcountp __attribute__((visibility("protected")));

void *__program_entry_point __attribute__((visibility("protected")));
void *__top_of_initial_stack __attribute__((visibility("protected")));

static _Bool tried_to_initialize;
void __runt_auxv_init(void) __attribute__((constructor(101)));
void __runt_auxv_init(void)
{
	/* We might get called more than once. */
	if (tried_to_initialize) return;
	tried_to_initialize = 1;

	/* PROBLEM. we might want to be called before libc is initialized.
	 * E.g. we do this in trace-syscalls.so, which uses *us* to get
	 * the auxv address and initialize its private copy of musl. BUT
	 * we bootstrap access to the auxv via environ, which is not yet
	 * initialized if libc is not initialized.
	 * HACK: we use __libc_stack_end if it is defined.
	 * Using /proc/self/stat would be fractionally more portable, albeit
	 * still Linux-specific and requiring file I/O. */
	if (!environ && !&__libc_stack_end) abort();
	if (environ) __aux_vector_start = get_auxv((char **) environ, environ[0]);
	/* An empty environ gives get_auxv nothing to search from. */
	if (!__aux_vector_start) __aux_vector_start = get_auxv_via_libc_stack_end();
	if (!__aux_vector_start) return;

	struct auxv_limits lims = get_auxv_limits(__aux_vector_start);
	__auxv_asciiz_start = lims.asciiz_start;
	__auxv_asciiz_end = lims.asciiz_end;
	__env_vector_start = lims.env_vector_start;
	__env_vector_terminator = lims.env_vector_terminator;
	__arg_vector_start = lims.arg_vector_start;
	__arg_vector_terminator = lims.arg_vector_terminator;
	__aux_vector_terminator = lims.aux_vector_terminator;
	__auxv_program_argcountp = lims.p_argcount;
	
	ElfW(auxv_t) *found_at_entry = auxv_lookup(__aux_vector_start, AT_ENTRY);
	if (found_at_entry) __program_entry_point = (void*) found_at_entry->a_un.a_val;
}


_Bool __runt_auxv_get_asciiz(const char **out_start, const char **out_end)
{
	if (out_start) *out_start = __auxv_asciiz_start;
	if (out_end) *out_end = __auxv_asciiz_end;
	return 1;
}
_Bool __runt_auxv_get_argv(const char ***out_start, const char ***out_terminator)
{
	if (out_start) *out_start = __arg_vector_start;
	if (out_terminator) *out_terminator = __arg_vector_terminator;
	return 1;
}

_Bool __runt_auxv_get_env(const char ***out_start, const char ***out_terminator)
{
	if (out_start) *out_start = __env_vector_start;
	if (out_terminator) *out_terminator = __env_vector_terminator;
	return 1;
}

_Bool __runt_auxv_get_auxv(const ElfW(auxv_t) **out_start, ElfW(auxv_t) **out_terminator)
{
	if (out_start) *out_start = __aux_vector_start;
	if (out_terminator) *out_terminator = __aux_vector_terminator;
	return 1;
}
void *__runt_auxv_get_program_entry_point(void)
{
	return __program_entry_point;
}

/* Typically on a Linux machine, the key/value content of the auxv would include
 * the following information.
 
AT_SYSINFO_EHDR // vdso's base address
AT_HWCAP        // bitmask of processor capabilities
AT_PAGESZ       // page size
AT_CLKTCK       // granularity of times(2)
AT_PHDR         // program headers address
AT_PHENT        // size of one phdr
AT_PHNUM        // number of phdrs
AT_BASE         // base address of the interpreter (usu. dynamic linker)
AT_FLAGS        // flags (unused on Linux)
AT_ENTRY        // entry point of executable
AT_UID          // real user ID
AT_EUID         // effective user ID
AT_GID          // real group ID
AT_EGID         // effective group ID
AT_SECURE       // nonzero if caps/uids elevated => libc/ld.so have modified behaviour
AT_RANDOM       // pointer to 16 bytes of random data
AT_EXECFN       // pointer to string containing pathname by which program was executed
AT_PLATFORM     // pointer to string identifying platform, as used by ld.so to interpret rpath

*/
