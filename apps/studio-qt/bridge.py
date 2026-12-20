"""ctypes adapter for the Rust SDK. No subprocess arguments or raw file keys."""
from __future__ import annotations
import ctypes as C
from dataclasses import dataclass
from pathlib import Path
import sys

U8 = C.c_uint8
U8P = C.POINTER(U8)

class Slice(C.Structure):
    _fields_ = [("data", U8P), ("len", C.c_size_t)]

class Request(C.Structure):
    _fields_ = [("abi_version", C.c_uint32), ("operation", C.c_uint32),
                *[(n, Slice) for n in ("input", "output", "credential", "server_url", "ca_path", "subject")]]

class SigningRequest(C.Structure):
    _fields_ = [(n,C.c_uint32) for n in ("abi_version","operation","days","reserved")] + [
        (n,Slice) for n in ("input","document","key","output","credential","product","subject","server_id","server_url","ca_path")]

class DeviceRequest(C.Structure):
    _fields_ = [(n,C.c_uint32) for n in ("abi_version","operation","days","reserved")] + [
        (n,Slice) for n in ("key","document","device_public","locator","provider","output","credential","token","product","subject","server_id","server_url","ca_path")]

class DeviceResult(C.Structure):
    _fields_ = [("expires",C.c_uint64),("device_id",U8*32),("license_id",U8*16),("id_kind",U8),("reserved",U8*7)]

class Result(C.Structure):
    _fields_ = [("bytes", C.c_uint64), ("id", U8 * 16),
                ("id_kind", U8), ("pending", U8), ("reserved", U8 * 6)]

@dataclass(frozen=True)
class Outcome:
    code: int
    count: int = 0
    identifier: str = ""
    id_kind: int = 0
    message: str = ""

def wipe(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0

def default_library() -> Path:
    root = Path(__file__).resolve().parents[2]
    filename = ("kryptolith_sdk.dll" if sys.platform == "win32" else
                "libkryptolith_sdk.dylib" if sys.platform == "darwin" else "libkryptolith_sdk.so")
    for profile in ("release", "debug"):
        candidate = root / "target" / profile / filename
        if candidate.is_file():
            return candidate
    return root / "target" / "release" / filename

class Bridge:
    def __init__(self, path: Path):
        # Load only the explicit or project-local library, never search arbitrary PATH names.
        self.path = Path(path).resolve(strict=True)
        self.lib = C.CDLL(str(self.path))
        self.lib.kryptolith_abi_version.argtypes = []
        self.lib.kryptolith_abi_version.restype = C.c_uint32
        if self.lib.kryptolith_abi_version() != 1:
            raise RuntimeError("Несовместимая версия Kryptolith SDK")
        self.lib.kryptolith_run.argtypes = [C.POINTER(Request), C.POINTER(Result), U8P, C.c_size_t]
        self.lib.kryptolith_run.restype = C.c_int32
        self.lib.kryptolith_signing_abi_version.argtypes = []
        self.lib.kryptolith_signing_abi_version.restype = C.c_uint32
        if self.lib.kryptolith_signing_abi_version() != 1:
            raise RuntimeError("Несовместимая версия Signing SDK")
        self.lib.kryptolith_signing_run.argtypes = [C.POINTER(SigningRequest), C.POINTER(Result), U8P, C.c_size_t]
        self.lib.kryptolith_signing_run.restype = C.c_int32
        self.lib.kryptolith_device_abi_version.argtypes=[]
        self.lib.kryptolith_device_abi_version.restype=C.c_uint32
        if self.lib.kryptolith_device_abi_version()!=1:
            raise RuntimeError("Несовместимая версия Device SDK")
        self.lib.kryptolith_device_run.argtypes=[C.POINTER(DeviceRequest),C.POINTER(DeviceResult),U8P,C.c_size_t]
        self.lib.kryptolith_device_run.restype=C.c_int32

    def run(self, operation: int, credential: bytearray, *, source: str = "",
            output: str = "", server_url: str = "", ca_path: str = "", subject: str = "",
            document: str = "", key: str = "", product: str = "", server_id: str = "", days: int = 0,
            device_public: str = "", locator: str = "", provider: str = "", token: bytearray | None = None) -> Outcome:
        # Keep owning buffers and arrays alive throughout the synchronous native call.
        # The mutable credential is wiped even on error; Python/Qt may have earlier text copies.
        buffers = [bytearray(source, "utf-8"), bytearray(output, "utf-8"), credential,
                   bytearray(server_url, "utf-8"), bytearray(ca_path, "utf-8"), bytearray(subject, "utf-8")]
        device = operation >= 20
        signing = 10 <= operation < 20
        token = token if token is not None else bytearray()
        if signing:
            buffers = [bytearray(source,"utf-8"),bytearray(document,"utf-8"),bytearray(key,"utf-8"),
                       bytearray(output,"utf-8"),credential,bytearray(product,"utf-8"),bytearray(subject,"utf-8"),
                       bytearray(server_id,"utf-8"),bytearray(server_url,"utf-8"),bytearray(ca_path,"utf-8")]
        if device:
            buffers=[bytearray(key,"utf-8"),bytearray(document,"utf-8"),bytearray(device_public,"utf-8"),bytearray(locator,"utf-8"),bytearray(provider,"utf-8"),
                bytearray(output,"utf-8"),credential,token,bytearray(product,"utf-8"),bytearray(subject,"utf-8"),bytearray(server_id,"utf-8"),
                bytearray(server_url,"utf-8"),bytearray(ca_path,"utf-8")]
        arrays = []
        try:
            slices = []
            for buf in buffers:
                if not buf:
                    slices.append(Slice(None, 0))
                else:
                    array = (U8 * len(buf)).from_buffer(buf)
                    arrays.append(array)
                    slices.append(Slice(C.cast(array, U8P), len(buf)))
            req = DeviceRequest(1,operation,days,0,*slices) if device else SigningRequest(1,operation,days,0,*slices) if signing else Request(1, operation, *slices)
            result = DeviceResult() if device else Result()
            error = (U8 * 2048)()
            native=self.lib.kryptolith_device_run if device else self.lib.kryptolith_signing_run if signing else self.lib.kryptolith_run
            code = int(native(C.byref(req), C.byref(result), error, len(error)))
            message = bytes(error).split(b"\x00", 1)[0].decode("utf-8", "replace")
            if device:
                identifier=bytes(result.license_id).hex() if result.id_kind==3 else bytes(result.device_id).hex() if result.id_kind==4 else ""
                return Outcome(code,int(result.expires),identifier,int(result.id_kind),message)
            return Outcome(code, int(result.bytes), bytes(result.id).hex() if result.id_kind else "",
                           int(result.id_kind), message)
        finally:
            wipe(credential)
            wipe(token)
