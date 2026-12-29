"""Optional native directory metadata reader. No implicit compilation or fallback."""
import ctypes as C
import hashlib
import os
import sys
from pathlib import Path

ABI = 1
BATCH = 64
LIBRARY = Path(__file__).resolve().with_name(
    "_storage_native.dylib" if sys.platform == "darwin" else "_storage_native.so")
SOURCE = Path(__file__).resolve().with_name("native_scan.c")


class Record(C.Structure):
    _fields_ = [
        ("dev", C.c_uint64), ("ino", C.c_uint64), ("nlink", C.c_uint64),
        ("size", C.c_int64), ("blocks", C.c_int64), ("mode", C.c_uint32),
        ("error", C.c_int32), ("name_length", C.c_uint32),
        ("name", C.c_char * 1024),
    ]


def failed(path):
    code = C.get_errno()
    return OSError(code, os.strerror(code), path)


class NativeEntry:
    __slots__ = ("name", "path", "_error", "_eager", "st_dev", "st_ino", "st_nlink",
                 "st_size", "st_blocks", "st_mode")

    def __init__(self, prefix, record, eager):
        self.name = os.fsdecode(record.name)
        self.path = prefix + self.name
        self._eager = eager
        self._error = record.error
        # Copy fields: unlike ctypes record views, this remains valid after refills.
        if eager and not record.error:
            self.st_dev = record.dev
            self.st_ino = record.ino
            self.st_nlink = record.nlink
            self.st_size = record.size
            self.st_blocks = record.blocks
            self.st_mode = record.mode

    def stat(self, *, follow_symlinks=False):
        if follow_symlinks:
            raise ValueError("Native reader never follows symbolic links.")
        if not self._eager:
            return os.lstat(self.path)
        if self._error:
            raise OSError(self._error, os.strerror(self._error), self.path)
        return self


class NativeDirectory:
    __slots__ = ("backend", "path", "monitor", "eager", "handle", "buf", "pos", "count", "prefix")

    def __init__(self, backend, path, st, monitor, eager):
        self.backend, self.path, self.monitor, self.eager = backend, path, monitor, eager
        self.handle = None
        self.prefix = path.rstrip(os.sep) + os.sep
        self.buf = (Record * BATCH)()
        self.pos = self.count = 0
        self.handle = backend.lib.sa_open(os.fsencode(path), st.st_dev, st.st_ino, int(eager))
        if not self.handle:
            raise failed(path)

    def __iter__(self):
        return self

    def __next__(self):
        if not self.handle:
            raise StopIteration
        if self.pos == self.count:
            n = self.monitor.call("native_batch", self.path, self.backend.lib.sa_read,
                                  self.handle, self.buf, BATCH)
            if n < 0:
                exc = failed(self.path)
                self.close()
                raise exc
            if not n:
                self.close()
                raise StopIteration
            self.pos, self.count = 0, n
            self.backend.batches += 1
            self.backend.records += n
        e = NativeEntry(self.prefix, self.buf[self.pos], self.eager)
        self.pos += 1
        return e

    def close(self):
        if self.handle:
            self.backend.lib.sa_close(self.handle)
            self.handle = None


class NativeBackend:
    def __init__(self, path=LIBRARY):
        if not Path(path).is_file():
            raise OSError("Native reader is not built. Run python3 build_native.py without sudo.")
        lib = C.CDLL(str(path), use_errno=True)
        for name in ("sa_abi", "sa_record_size", "sa_name_offset"):
            getattr(lib, name).argtypes = []
            getattr(lib, name).restype = C.c_size_t if name != "sa_abi" else C.c_uint32
        if (lib.sa_abi() != ABI or lib.sa_record_size() != C.sizeof(Record) or
                lib.sa_name_offset() != Record.name.offset):
            raise OSError("Incompatible native reader. Rebuild with python3 build_native.py.")
        lib.sa_source_hash.argtypes = []
        lib.sa_source_hash.restype = C.c_char_p
        expected = hashlib.sha256(SOURCE.read_bytes()).hexdigest().encode("ascii")
        if lib.sa_source_hash() != expected:
            raise OSError("Native reader is stale; rebuild with python3 build_native.py.")
        lib.sa_open.argtypes = [C.c_char_p, C.c_uint64, C.c_uint64, C.c_int]
        lib.sa_open.restype = C.c_void_p
        lib.sa_read.argtypes = [C.c_void_p, C.POINTER(Record), C.c_uint32]
        lib.sa_read.restype = C.c_int
        lib.sa_close.argtypes = [C.c_void_p]
        lib.sa_close.restype = None
        self.lib, self.batches, self.records = lib, 0, 0

    def open(self, path, st, monitor, *, eager):
        return NativeDirectory(self, path, st, monitor, eager)
