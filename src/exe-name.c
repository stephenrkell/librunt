#define _GNU_SOURCE

#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <stdio.h>
#include <link.h>
#include <errno.h>
#include "librunt.h"
#include "librunt_private.h"
#include "relf.h"

#ifdef _LIBGEN_H
#error "exe-name.c needs GNU basename() so must not include libgen.h"
#endif

char *get_exe_command_fullname(void) __attribute__((visibility("hidden")));
char *get_exe_command_fullname(void)
{
	static char exe_fullname[4096];
	static _Bool tried;
	if (!exe_fullname[0] && !tried)
	{
		// grab the executable's filename; if we fail, we won't try again
		tried = 1;
		/* Use auxv, not /proc. It's more portable, sort of. */
		struct auxv_limits limits;
		ElfW(auxv_t) *p_auxv = environ ? get_auxv(environ, &limits) : NULL;
		if (p_auxv)
		{
			limits = get_auxv_limits(p_auxv);
			ElfW(auxv_t) *found_base_ent = auxv_lookup(p_auxv, AT_BASE);
			ElfW(auxv_t) *found_execfn_ent = auxv_lookup(p_auxv, AT_EXECFN);
			if (found_base_ent && found_base_ent->a_un.a_val == 0)
			{
				/* This means the interpreter is masquerading as the
				 * executable. The 'real' executable, which is what we
				 * want, is in the argv. Luckily, the ld.so has fixed
				 * up the argument vector for us. We need to realpath
				 * it, though. */
				strncpy(exe_fullname, realpath_quick(limits.arg_vector_start[0]),
					sizeof exe_fullname);
				exe_fullname[sizeof exe_fullname - 1] = '\0';
				goto out;
			}
			if (found_execfn_ent)
			{
				strncpy(exe_fullname, realpath_quick((char*) found_execfn_ent->a_un.a_val),
					sizeof exe_fullname);
				exe_fullname[sizeof exe_fullname - 1] = '\0';
				goto out;
			}
		}
		// OK, fall back on /proc
		// FIXME: this is sysdep!
		// It also can only get the dynobj but not the command.
		int ret __attribute__((unused))
		 = readlink("/proc/self/exe", exe_fullname, sizeof exe_fullname);
		errno = 0;
	}
out:
	if (exe_fullname[0]) return exe_fullname;
	else return NULL;
}

/* See librunt.h, but in short,
 * "exe" "dynobj" implies (1) must never be the dynamic linker itself, even if invoked chain loader,
 *                    and (2) must be an ELF file, not myscript.sh or similar.
 * FIXME: without an auxv, the code below snarfs argv[0] as seen by the dynamic
 * linker. I'm not sure that's correct! */
char *get_exe_dynobj_fullname(void) __attribute__((visibility("hidden")));
char *get_exe_dynobj_fullname(void)
{
	static char exe_fullname[4096];
	static _Bool tried;
	if (!exe_fullname[0] && !tried) // FIXME: this is racy. Local lock?
	{
		/* What is "the executable"? We take it to mean the unique executable file
		 * that the dynamic linker has loaded. That is sometimes, but not always,
		 * /proc/self/exe, which is the dynobj the kernel loaded at exec time. It's
		 * "not always" because that might itself be a dynamic linker or chain loader.
		 * If it is, we want the executable that *that* loads. How can we get it?
		 *
		 * It's surprisingly tricky. map_files might be the right interface, if we
		 * can get hold of a virtual address that we know is in the executable,
		 * e.g. its l_ld. Is there another way?
		 *
		 * Let's poke around in the glibc ld.so sources. We find in dladdr.c...

			static inline void
			__attribute ((always_inline))
			determine_info (const ElfW(Addr) addr, struct link_map *match, Dl_info *info,
			    	struct link_map **mapp, const ElfW(Sym) **symbolp)
			{
			  // Now we know what object the address lies in.
			  info->dli_fname = match->l_name;
			  info->dli_fbase = (void *) match->l_map_start;

			  // If this is the main program the information is incomplete. 
			  if (__builtin_expect (match->l_name[0], 'a') == '\0'
				  && match->l_type == lt_executable)
				  info->dli_fname = _dl_argv[0];

		 * ... can we get at _dl_argv? YES. It's a symbol in the dynamic symbol table
		 * of the dynamic linker. So we might imagine doing:
		 *
		 * extern char *_dl_argv[] __attribute__((weak));
		 * if (&_dl_argv) return _dl_argv[0];
		 *
		 * but PROBLEM: this doesn't work in a chain load context, because we don't link
		 * against the ld.so! We're just a statically linked binary floating in the address
		 * space.
		 *
		 * We could find the ld.so's link_map entry and fake_dlsym on it.
		 * How do we identify the ld.so's link map?
		 * It's the one with l_addr equal to AT_BASE, if AT_BASE is non-zero.
		 * Otherwise, "we are the executable" but the dynamic linker adjusts for this...
		 * A problem with _dl_argv is that it is very sysdep, probably glibc-specific.
		 * So I suppose we should not be afraid to match against the ld.so name.
		 * How would we do it otherwise? map_files I suppose.
		 */
		ElfW(auxv_t) *p_auxv = get_auxv_via_libc_stack_end();
		ElfW(auxv_t) *found_base_ent = p_auxv ? auxv_lookup(p_auxv, AT_BASE) : NULL;
		ElfW(auxv_t) *found_execfn_ent = p_auxv ? auxv_lookup(p_auxv, AT_EXECFN) : NULL;
		if (found_base_ent && found_base_ent->a_un.a_val != 0) goto proc;
		if (found_base_ent && found_execfn_ent)
		{
			const char *real = realpath_quick((char*) found_execfn_ent->a_un.a_val);
			if (real)
			{
				strncpy(exe_fullname, real, sizeof exe_fullname);
				exe_fullname[sizeof exe_fullname - 1] = '\0';
				goto out;
			}
		}
		struct link_map *ldso_handle = NULL;
		for (struct link_map *l = find_r_debug()->r_map; l; l = l->l_next)
		{
			if (0 == strcmp(l->l_name, __ldso_name)) { ldso_handle = l; break; }
		}
		if (ldso_handle)
		{
			void *found = fake_dlsym(ldso_handle, "_dl_argv");
			if (found && found != (void*)-1)
			{
				/* *found* points to _dl_argv, which is a char**. So
				 * "found" is a char***. */
				strncpy(exe_fullname, (*(char ***) found)[0], sizeof exe_fullname);
				exe_fullname[sizeof exe_fullname - 1] = '\0';
				goto out;
			}
		}
		// if we got here, try some other interface
		// TODO: try map_files before we do /proc/self/exe
		// TODO: if auxv[AT_BASE] == 0, /proc/self/exe is guaranteed to be wrong
		//     and so we should abort.
		// I *think* chain loader cases are no different... a requested chain loader
		// should work via /proc/self/exe, but not an invoked one.

	proc: ;
		int ret __attribute__((unused))
		 = readlink("/proc/self/exe", exe_fullname, sizeof exe_fullname);
		errno = 0;
	}
out:
	if (exe_fullname[0]) return exe_fullname;
	return NULL;
}

/* better name for the public version */
const char *__runt_get_exe_realpath(void)
{ return get_exe_dynobj_fullname(); }

char *get_exe_command_basename(void) __attribute__((visibility("hidden")));
char *get_exe_command_basename(void)
{
	static char exe_basename[4096];
	static _Bool tried;
	if (!exe_basename[0] && !tried)
	{
		tried = 1;
		char *exe_fullname = get_exe_command_fullname();
		if (exe_fullname)
		{
			strncpy(exe_basename, basename(exe_fullname), sizeof exe_basename); // GNU basename
			exe_basename[sizeof exe_basename - 1] = '\0';
		}
	}
	if (exe_basename[0]) return exe_basename;
	else return NULL;
}

// FIXME: modularise sysdep stuff better
#if defined(__x86_64__)
const char __ldso_name[] __attribute__((visibility("protected"))) = "/lib64/ld-linux-x86-64.so.2";
#elif defined (__i386__)
const char __ldso_name[] __attribute__((visibility("protected"))) = "/lib/ld-linux.so.2";
#elif defined (__arm__) && defined(__ARM_EABI__) && defined(__ARM_FP)
const char __ldso_name[] __attribute__((visibility("protected"))) = "/lib/ld-linux-armhf.so.3";
#else
#error "Unrecognised architecture/ABI"
#endif
