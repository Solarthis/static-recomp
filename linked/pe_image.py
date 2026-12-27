"""Bounded PE32+ (x86-64) reader: everything needed to decide what is code, what is
immutable data and where functions begin/end. Never maps or executes the input."""

from __future__ import annotations

import bisect
import dataclasses
import pathlib
import struct
from typing import Dict, List, Optional, Tuple, Union

SCN_INITIALIZED = 0x00000040
SCN_DISCARDABLE = 0x02000000
SCN_EXECUTE = 0x20000000
SCN_READ = 0x40000000
SCN_WRITE = 0x80000000

DIR_EXPORT, DIR_IMPORT, DIR_EXCEPTION, DIR_BASERELOC = 0, 1, 3, 5
DIR_LOADCFG, DIR_IAT, DIR_DELAY = 10, 12, 13
# IMAGE_LOAD_CONFIG_DIRECTORY64 fields that point at slots the OS loader patches.
_LOADCFG_PATCHED = (112, 120, 216, 232, 280, 288, 296, 304, 312)
_LOADCFG_CHPE = 200
_MAX_THUNKS = 1 << 20


class PEError(Exception):
    """The file is not a PE32+ x86-64 image this tool can reason about."""


@dataclasses.dataclass(frozen=True)
class Section:
    name: str
    rva: int
    vsize: int
    raw_off: int
    raw_size: int  # bytes really backed by the file, never more than vsize
    flags: int

    @property
    def end(self) -> int:
        return self.rva + self.vsize

    @property
    def is_code(self) -> bool:
        return bool(self.flags & SCN_EXECUTE)

    @property
    def is_immutable(self) -> bool:
        return (self.flags & (SCN_READ | SCN_INITIALIZED)) == (SCN_READ | SCN_INITIALIZED) and not (
            self.flags & (SCN_WRITE | SCN_EXECUTE | SCN_DISCARDABLE))


@dataclasses.dataclass(frozen=True)
class RuntimeFunction:
    begin: int
    end: int
    unwind: int


class PEImage:
    def __init__(self, source: Union[str, pathlib.Path, bytes, bytearray]) -> None:
        if isinstance(source, (bytes, bytearray)):
            self.data, self.source = bytes(source), "<bytes>"
        else:
            self.data, self.source = pathlib.Path(source).read_bytes(), pathlib.Path(source).name
        self._parse_headers()
        self.runtime_functions = self._parse_pdata()
        self._begins = [f.begin for f in self.runtime_functions]
        self.base_relocs = self._parse_base_relocs()
        self.protected = self._loader_patched_ranges()
        self.exports, self.skipped_exports = self._parse_exports()

    # ---- raw access ----
    def _file(self, fmt: str, off: int) -> tuple:
        if off < 0 or off + struct.calcsize(fmt) > len(self.data):
            raise PEError(f"truncated structure at file offset 0x{off:x}")
        return struct.unpack_from(fmt, self.data, off)

    def section_at(self, rva: int) -> Optional[Section]:
        i = bisect.bisect_right(self._sect_rvas, rva) - 1
        if i >= 0 and rva < self.sections[i].end:
            return self.sections[i]
        return None

    def read(self, rva: int, size: int) -> bytes:
        s = self.section_at(rva)
        if s is None or size < 0 or rva + size > s.end:
            raise PEError(f"RVA range 0x{rva:x}+0x{size:x} is not inside one section")
        o = rva - s.rva
        raw = self.data[s.raw_off + o: s.raw_off + min(s.raw_size, o + size)] if o < s.raw_size else b""
        return raw + bytes(size - len(raw))

    def _rva(self, fmt: str, rva: int) -> tuple:
        return struct.unpack(fmt, self.read(rva, struct.calcsize(fmt)))

    def _cstr(self, rva: int) -> str:
        s = self.section_at(rva)
        if s is None:
            raise PEError(f"string RVA 0x{rva:x} is not mapped")
        raw = self.read(rva, min(4096, s.end - rva))
        n = raw.find(b"\0")
        if n < 0:
            raise PEError(f"unterminated string at RVA 0x{rva:x}")
        return raw[:n].decode("ascii", "backslashreplace")

    # ---- headers ----
    def _parse_headers(self) -> None:
        if self.data[:2] != b"MZ":
            raise PEError("missing MZ signature")
        pe = self._file("<I", 0x3C)[0]
        if self._file("<4s", pe)[0] != b"PE\0\0":
            raise PEError("missing PE signature")
        machine, nsect, _, _, _, opt_size, _ = self._file("<HHIIIHH", pe + 4)
        if machine != 0x8664:
            raise PEError(f"machine 0x{machine:04x} is not x86-64")
        opt = pe + 24
        if self._file("<H", opt)[0] != 0x20B or opt_size < 112:
            raise PEError("not a PE32+ optional header")
        self.image_base, = self._file("<Q", opt + 24)
        self.image_size, = self._file("<I", opt + 56)
        ndirs, = self._file("<I", opt + 108)
        if ndirs > 16 or 112 + ndirs * 8 > opt_size:
            raise PEError("invalid data directory count")
        dirs = [self._file("<II", opt + 112 + i * 8) for i in range(ndirs)]
        self.dirs = dirs + [(0, 0)] * (16 - ndirs)
        if self.image_base & 0xFFFF or self.image_base == 0 or self.image_base + self.image_size >= 1 << 47:
            raise PEError("invalid ImageBase/SizeOfImage")
        self.sections: List[Section] = []
        if not 0 < nsect <= 96:
            raise PEError(f"invalid section count {nsect}")
        for i in range(nsect):
            name, vsize, rva, rsize, roff, _, _, _, _, flags = self._file("<8sIIIIIIHHI", opt + opt_size + i * 40)
            vsize = vsize or rsize
            rsize = min(rsize, vsize)
            if rsize and roff + rsize > len(self.data):
                raise PEError(f"section {i} raw data extends past end of file")
            if rva + vsize > self.image_size:
                raise PEError(f"section {i} extends past SizeOfImage")
            if vsize:
                self.sections.append(Section(name.split(b"\0")[0].decode("ascii", "backslashreplace"),
                                             rva, vsize, roff, rsize, flags))
        self.sections.sort(key=lambda s: s.rva)
        for a, b in zip(self.sections, self.sections[1:]):
            if a.end > b.rva:
                raise PEError("overlapping sections")
        self._sect_rvas = [s.rva for s in self.sections]

    def _parse_pdata(self) -> List[RuntimeFunction]:
        rva, size = self.dirs[DIR_EXCEPTION]
        if not size:
            return []
        if size % 12:
            raise PEError("exception directory size is not a multiple of 12")
        out = [RuntimeFunction(*t) for t in struct.iter_unpack("<III", self.read(rva, size))]
        prev = 0
        for f in out:
            s = self.section_at(f.begin)
            if f.begin < prev or f.end <= f.begin or s is None or not s.is_code or f.end > s.end:
                raise PEError(f"invalid or unsorted .pdata entry at RVA 0x{f.begin:x}")
            prev = f.end
        return out

    def _parse_base_relocs(self) -> List[int]:
        rva, size = self.dirs[DIR_BASERELOC]
        out: List[int] = []
        blob = self.read(rva, size) if size else b""
        off = 0
        while off + 8 <= len(blob):
            page, bsize = struct.unpack_from("<II", blob, off)
            if bsize < 8 or bsize % 2 or off + bsize > len(blob):
                raise PEError("malformed base relocation block")
            for (e,) in struct.iter_unpack("<H", blob[off + 8: off + bsize]):
                if e >> 12 == 10:
                    out.append(page + (e & 0xFFF))
                elif e >> 12:
                    raise PEError(f"unsupported base relocation type {e >> 12}")
            off += bsize
        out.sort()
        return out

    def _loader_patched_ranges(self) -> List[Tuple[int, int]]:
        """Read-only-looking slots that the loader writes: IATs, delay-load and CFG pointers."""
        out: List[Tuple[int, int]] = []

        def thunks(rva: int) -> None:
            for n in range(_MAX_THUNKS):
                if self._rva("<Q", rva + n * 8)[0] == 0:
                    out.append((rva, rva + (n + 1) * 8))
                    return
            raise PEError("unterminated import thunk array")

        if self.dirs[DIR_IAT][1]:
            rva, size = self.dirs[DIR_IAT]
            out.append((rva, rva + size))
        rva, size = self.dirs[DIR_IMPORT]
        if size:
            for n in range(65536):
                d = self._rva("<IIIII", rva + n * 20)
                if d[3] == 0 and d[4] == 0:
                    break
                thunks(d[4])
            out.append((rva, rva + (n + 1) * 20))
        rva, size = self.dirs[DIR_DELAY]
        if size:
            for n in range(65536):
                d = self._rva("<8I", rva + n * 32)
                if d[1] == 0:
                    break
                if not d[0] & 1:
                    raise PEError("delay import descriptor is not RVA based")
                out.append((d[2], d[2] + 8))
                thunks(d[3])
        rva, size = self.dirs[DIR_LOADCFG]
        if size:
            length = self._rva("<I", rva)[0]
            if length >= _LOADCFG_CHPE + 8 and self._rva("<Q", rva + _LOADCFG_CHPE)[0]:
                raise PEError("ARM64EC/CHPE hybrid image")
            for off in _LOADCFG_PATCHED:
                if length >= off + 8:
                    slot = self._rva("<Q", rva + off)[0] - self.image_base
                    if 0 < slot < self.image_size:
                        out.append((slot, slot + 8))
        return sorted(out)

    def _parse_exports(self) -> Tuple[Dict[str, int], Dict[str, str]]:
        rva, size = self.dirs[DIR_EXPORT]
        if not size:
            return {}, {}
        h = self._rva("<IIHHIIIIIII", rva)
        nfuncs, nnames, funcs, names, ords = h[6:11]
        if nfuncs > 1 << 20 or nnames > 1 << 20:
            raise PEError("implausible export count")
        good: Dict[str, int] = {}
        skipped: Dict[str, str] = {}
        for i in range(nnames):
            name = self._cstr(self._rva("<I", names + i * 4)[0])
            o, = self._rva("<H", ords + i * 2)
            if o >= nfuncs:
                raise PEError("export ordinal out of range")
            target, = self._rva("<I", funcs + o * 4)
            s = self.section_at(target)
            if rva <= target < rva + size:
                skipped[name] = "forwarder"
            elif s is None or not s.is_code:
                skipped[name] = "not code"
            else:
                good[name] = target
        return good, skipped

    # ---- queries ----
    def runtime_function(self, rva: int) -> Optional[RuntimeFunction]:
        i = bisect.bisect_right(self._begins, rva) - 1
        if i >= 0 and rva < self.runtime_functions[i].end:
            return self.runtime_functions[i]
        return None

    def next_function_begin(self, rva: int) -> Optional[int]:
        i = bisect.bisect_right(self._begins, rva)
        return self._begins[i] if i < len(self._begins) else None

    def has_base_reloc(self, start: int, end: int) -> bool:
        i = bisect.bisect_left(self.base_relocs, start - 7)
        return i < len(self.base_relocs) and self.base_relocs[i] < end

    def immutable_regions(self, sect: Section) -> List[Tuple[int, int]]:
        """[start, end) RVA pieces of a read-only section minus loader-patched slots."""
        out, pos = [], sect.rva
        for a, b in self.protected:
            if b <= pos or a >= sect.end:
                continue
            if a > pos:
                out.append((pos, a))
            pos = max(pos, b)
        if pos < sect.end:
            out.append((pos, sect.end))
        return out
