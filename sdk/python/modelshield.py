"""Thin v1 admission binding. Only load an explicitly trusted native library."""
import ctypes as ct
import os
from pathlib import Path


class _Policy(ct.Structure):
    _fields_ = [("size", ct.c_size_t), ("max_bytes", ct.c_uint64)] + [
        (key, ct.c_char_p) for key in ("package", "public", "data", "scratch",
                                      "store", "model", "version", "sha256")
    ]


def _bytes(value):
    data = os.fsencode(value)
    if not data or b"\x00" in data:
        raise ValueError("invalid field")
    return data


class Admission:
    def __init__(self, library):
        if not Path(library).is_absolute():
            raise ValueError("absolute library path required")
        lib = ct.CDLL(os.fspath(library))
        lib.ms_abi_version.argtypes = []
        lib.ms_abi_version.restype = ct.c_uint32
        if lib.ms_abi_version() != 1:
            raise RuntimeError("unsupported ModelShield ABI")
        self._call = lib.ms_admit_v1
        self._call.argtypes = [ct.POINTER(_Policy)]
        self._call.restype = ct.c_int

    def admit(self, package, *, public_key, data_key, scratch, trust_store,
              model_id, model_version, payload_sha256, max_bytes):
        if type(max_bytes) is not int or not 0 < max_bytes <= 64 << 30:
            raise ValueError("invalid size")
        fields = (package, public_key, data_key, scratch, trust_store,
                  model_id, model_version, payload_sha256)
        result = self._call(ct.byref(_Policy(ct.sizeof(_Policy), max_bytes,
                                            *map(_bytes, fields))))
        if result == 1:
            raise ValueError("invalid admission policy")
        if result == 2:
            raise PermissionError("admission rejected")
        if result:
            raise RuntimeError("admission failed")
