#pragma once
// Private helpers shared by proc.cpp and proc_util.cpp.
#include "zc/proc.h"

// Program for CreateProcessW per o->search: app = lpApplicationName ("" = none: legacy cmdline-only). False with err.
bool proc_resolve_program(const ProcOpts* o, wchar_t* app, u32 app_cap, char* err, u32 cap);
// Command line: o->cmdline as is, else quote(app) + quoted args. NUL-terminated.
bool proc_build_cmdline(const ProcOpts* o, wchar_t* app, u32 app_cap, Vec<wchar_t>* cmd, char* err, u32 cap);
// Environment block with o->env / o->path_prepend applied (+ NoDefaultCurrentDirectoryInExePath=1 when `no_cwd_exe`
// and neither the environment nor o->env names it). Returns 0 = nothing to change (inherit: pass null), 1 = built
// into `out`, -1 = out of memory.
int proc_build_env(const ProcOpts* o, bool no_cwd_exe, Vec<wchar_t>* out);

// Head + ring tail capture (Proc streams).
bool outcap_init(OutCap* c, u32 head, u32 tail);
void outcap_free(OutCap* c);
void outcap_add(OutCap* c, const char* s, u32 n);
void outcap_take(OutCap* c, Vec<char>* out);

// Appends bytes keeping b NUL-terminated; false when out of memory / over 4 GiB (b unchanged).
bool proc_buf_add(Vec<char>* b, const char* s, u32 n);
// Makes sure b->data is a valid (possibly empty) NUL-terminated string.
void proc_buf_terminate(Vec<char>* b);
// Keeps the first `cap` bytes only (no marker).
void proc_append_head(Vec<char>* b, const char* s, u32 n, u32 cap);
