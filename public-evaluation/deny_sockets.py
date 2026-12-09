# SPDX-License-Identifier: MIT
"""Linux process-level network denial, inherited by child processes."""
import ctypes
import errno
import os
import socket
import sys

lib = ctypes.CDLL("libseccomp.so.2")
lib.seccomp_init.argtypes = [ctypes.c_uint32]
lib.seccomp_init.restype = ctypes.c_void_p
lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
lib.seccomp_load.argtypes = [ctypes.c_void_p]
ctx = lib.seccomp_init(0x7fff0000)
if not ctx:
    raise RuntimeError("seccomp initialization failed")
for name in (b"socket",b"connect",b"bind",b"listen",b"accept",b"accept4",
             b"io_uring_setup",b"io_uring_enter",b"io_uring_register"):
    nr = lib.seccomp_syscall_resolve_name(name)
    if nr >= 0 and lib.seccomp_rule_add(ctx,0x00050000|errno.EPERM,nr,0):
        raise RuntimeError("seccomp rule failed")
if lib.seccomp_load(ctx):
    raise RuntimeError("seccomp load failed")
try:
    socket.socket()
except OSError as exc:
    if exc.errno != errno.EPERM:
        raise
else:
    raise RuntimeError("socket denial not effective")
os.execvp(sys.argv[1],sys.argv[1:])
