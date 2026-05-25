#!/usr/bin/env python3
"""Probe for CYBDZKJ-BSJ / TCC-TSY-TBY NFC reader over Linux hidraw.

This is intentionally dependency-free so it can run on amd64 and arm64
machines, including Raspberry Pi OS, as long as Linux exposes /dev/hidrawN.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import os
import select
import sys
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlparse


HID_ID = "0003:0483:4343"
REPORT_SIZE = 64
USB_VID = 0x0483
USB_PID = 0x4343
USB_IFACE = 1
USB_EP_IN = 0x82
USB_EP_OUT = 0x02

StopWhen = Callable[[int, bytes, bool], bool]


def find_devices() -> list[Path]:
    devices: list[Path] = []
    for node in sorted(Path("/sys/class/hidraw").glob("hidraw*")):
        try:
            real = os.path.realpath(node / "device")
        except OSError:
            continue
        if HID_ID in real:
            devices.append(Path("/dev") / node.name)
    return devices


def xor_checksum(payload: bytes, checksum_len: int | None = None) -> bytes:
    x = 0
    if checksum_len is None:
        checksum_len = len(payload)
    # The vendor implementation truncates the checksum loop to LEN_LO.
    # For short frames this is the full payload; for large NTAG dumps it is not.
    for byte in payload[:checksum_len]:
        x ^= byte
    return bytes((x ^ 0xFF, x))


def make_frame(cmd: int, payload: bytes = b"") -> bytes:
    if not 0 <= cmd <= 0xFFFF:
        raise ValueError("command must fit in uint16")
    if len(payload) > 0xFFFF:
        raise ValueError("payload too long")
    return (
        bytes((0x55, (cmd >> 8) & 0xFF, cmd & 0xFF, (len(payload) >> 8) & 0xFF, len(payload) & 0xFF))
        + payload
        + xor_checksum(payload, len(payload) & 0xFF)
    )


def parse_frames(buf: bytes) -> tuple[list[tuple[int, bytes, bool]], bytes]:
    frames: list[tuple[int, bytes, bool]] = []
    i = 0
    while i < len(buf):
        if buf[i] != 0x55:
            i += 1
            continue
        if i + 7 > len(buf):
            break
        cmd = (buf[i + 1] << 8) | buf[i + 2]
        length = (buf[i + 3] << 8) | buf[i + 4]
        end = i + 5 + length + 2
        if end > len(buf):
            break
        payload = buf[i + 5 : i + 5 + length]
        checksum = buf[i + 5 + length : end]
        frames.append((cmd, payload, checksum == xor_checksum(payload, length & 0xFF)))
        i = end
    return frames, buf[i:]


def hexdump(data: bytes) -> str:
    return " ".join(f"{byte:02x}" for byte in data)


def make_ndef_url(url: str) -> bytes:
    prefixes = [
        ("", 0x00),
        ("http://www.", 0x01),
        ("https://www.", 0x02),
        ("http://", 0x03),
        ("https://", 0x04),
    ]
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("URL must be absolute http(s)")
    prefix, code = max((p for p in prefixes if url.lower().startswith(p[0])), key=lambda p: len(p[0]))
    uri_tail = url[len(prefix) :].encode("utf-8")
    payload = bytes((code,)) + uri_tail
    if len(payload) > 255:
        raise ValueError("URL payload too long for short NDEF record")
    return bytes((0xD1, 0x01, len(payload), 0x55)) + payload


def make_ndef_tlv(ndef: bytes) -> bytes:
    if len(ndef) < 0xFF:
        return bytes((0x03, len(ndef))) + ndef + b"\xFE"
    if len(ndef) > 0xFFFF:
        raise ValueError("NDEF too long")
    return bytes((0x03, 0xFF, len(ndef) >> 8, len(ndef) & 0xFF)) + ndef + b"\xFE"


def decode_ndef_uri(user_data: bytes) -> str:
    url = decode_ndef_uri_complete(user_data)
    if url is None:
        raise RuntimeError("no NDEF URI TLV found")
    return url


def decode_ndef_uri_complete(user_data: bytes) -> str | None:
    i = 0
    while i < len(user_data):
        tlv_type = user_data[i]
        i += 1
        if tlv_type == 0x00:
            continue
        if tlv_type == 0xFE:
            break
        if i >= len(user_data):
            return None
        if user_data[i] == 0xFF:
            if i + 2 >= len(user_data):
                return None
            tlv_len = (user_data[i + 1] << 8) | user_data[i + 2]
            i += 3
        else:
            tlv_len = user_data[i]
            i += 1
        if len(user_data) < i + tlv_len:
            return None
        value = user_data[i : i + tlv_len]
        i += tlv_len
        if tlv_type != 0x03:
            continue
        if len(value) < 5 or value[0] != 0xD1 or value[1] != 0x01 or value[3] != 0x55:
            raise RuntimeError("NDEF message is not a short URI record")
        uri_len = value[2]
        if len(value) < 4 + uri_len:
            raise RuntimeError("NDEF URI record length is inconsistent")
        uri_payload = value[4 : 4 + uri_len]
        if not uri_payload:
            raise RuntimeError("NDEF URI payload is empty")
        prefixes = {
            0x00: "",
            0x01: "http://www.",
            0x02: "https://www.",
            0x03: "http://",
            0x04: "https://",
        }
        prefix = prefixes.get(uri_payload[0])
        if prefix is None:
            raise RuntimeError(f"unsupported URI prefix code 0x{uri_payload[0]:02x}")
        return prefix + uri_payload[1:].decode("utf-8")
    raise RuntimeError("no NDEF URI TLV found")


def default_type2_cc(tag_type: int) -> bytes:
    # NFC Forum Type 2 Capability Container. NTAG215 exposes 496 NDEF bytes.
    cc_size = {
        4: 0x12,  # NTAG213-sized
        5: 0x3E,  # NTAG215-sized
        6: 0x6D,  # NTAG216-sized
    }.get(tag_type)
    if cc_size is None:
        raise RuntimeError(f"no default Type 2 CC known for NTAG type {tag_type}")
    return bytes((0xE1, 0x10, cc_size, 0x00))


class Reader:
    def __init__(self, path: Path, verbose: bool = True) -> None:
        self.path = path
        self.verbose = verbose
        self.fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
        self._rx = b""

    def close(self) -> None:
        os.close(self.fd)

    def drain(self) -> None:
        while True:
            try:
                if not os.read(self.fd, REPORT_SIZE):
                    return
            except BlockingIOError:
                return

    def write_frame(self, frame: bytes) -> None:
        multi_report = len(frame) > REPORT_SIZE
        for offset in range(0, len(frame), REPORT_SIZE):
            chunk = frame[offset : offset + REPORT_SIZE]
            os.write(self.fd, chunk.ljust(REPORT_SIZE, b"\x00"))
            if multi_report:
                time.sleep(0.005)

    def read_frames(self, timeout: float = 5.0, stop_when: StopWhen | None = None) -> list[tuple[int, bytes, bool]]:
        frames: list[tuple[int, bytes, bool]] = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            readable, _, _ = select.select([self.fd], [], [], min(0.05, remaining))
            if not readable:
                continue
            try:
                chunk = os.read(self.fd, REPORT_SIZE)
            except BlockingIOError:
                continue
            if not chunk:
                continue
            if self.verbose:
                print(f"raw: {hexdump(chunk)}")
            self._rx += chunk
            found, self._rx = parse_frames(self._rx)
            frames.extend(found)
            if stop_when and any(stop_when(cmd, payload, ok) for cmd, payload, ok in found):
                break
        return frames

    def transact(
        self, cmd: int, payload: bytes = b"", timeout: float = 5.0, stop_when: StopWhen | None = None
    ) -> list[tuple[int, bytes, bool]]:
        frame = make_frame(cmd, payload)
        print(f"tx: cmd=0x{cmd:04x} len={len(payload)} {hexdump(frame)}")
        self.drain()
        self.write_frame(frame)
        return self.read_frames(timeout, stop_when)


class LibusbReader:
    def __init__(self, verbose: bool = True) -> None:
        self.verbose = verbose
        self._rx = b""
        self._lib = ctypes.CDLL("libusb-1.0.so")
        self._ctx = ctypes.c_void_p()
        self._handle = ctypes.c_void_p()
        self._setup_libusb()

    def _setup_libusb(self) -> None:
        lib = self._lib
        lib.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        lib.libusb_init.restype = ctypes.c_int
        lib.libusb_exit.argtypes = [ctypes.c_void_p]
        lib.libusb_open_device_with_vid_pid.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16]
        lib.libusb_open_device_with_vid_pid.restype = ctypes.c_void_p
        lib.libusb_claim_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_claim_interface.restype = ctypes.c_int
        lib.libusb_release_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_release_interface.restype = ctypes.c_int
        lib.libusb_close.argtypes = [ctypes.c_void_p]
        lib.libusb_interrupt_transfer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ubyte,
            ctypes.POINTER(ctypes.c_ubyte),
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
        ]
        lib.libusb_interrupt_transfer.restype = ctypes.c_int
        lib.libusb_detach_kernel_driver.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_detach_kernel_driver.restype = ctypes.c_int
        lib.libusb_attach_kernel_driver.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_attach_kernel_driver.restype = ctypes.c_int
        try:
            lib.libusb_set_auto_detach_kernel_driver.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.libusb_set_auto_detach_kernel_driver.restype = ctypes.c_int
        except AttributeError:
            pass

        rc = lib.libusb_init(ctypes.byref(self._ctx))
        if rc != 0:
            raise RuntimeError(f"libusb_init failed: {rc}")
        self._handle = lib.libusb_open_device_with_vid_pid(self._ctx, USB_VID, USB_PID)
        if not self._handle:
            raise RuntimeError("libusb could not open USB device 0483:4343")
        if hasattr(lib, "libusb_set_auto_detach_kernel_driver"):
            lib.libusb_set_auto_detach_kernel_driver(self._handle, 1)
        rc = lib.libusb_claim_interface(self._handle, USB_IFACE)
        if rc != 0:
            lib.libusb_detach_kernel_driver(self._handle, USB_IFACE)
            rc = lib.libusb_claim_interface(self._handle, USB_IFACE)
        if rc != 0:
            raise RuntimeError(f"libusb claim interface {USB_IFACE} failed: {rc}")

    def close(self) -> None:
        if self._handle:
            self._lib.libusb_release_interface(self._handle, USB_IFACE)
            self._lib.libusb_attach_kernel_driver(self._handle, USB_IFACE)
            self._lib.libusb_close(self._handle)
            self._handle = ctypes.c_void_p()
        if self._ctx:
            self._lib.libusb_exit(self._ctx)
            self._ctx = ctypes.c_void_p()

    def _interrupt_read(self, timeout_ms: int) -> bytes | None:
        buf = (ctypes.c_ubyte * REPORT_SIZE)()
        transferred = ctypes.c_int()
        rc = self._lib.libusb_interrupt_transfer(
            self._handle, USB_EP_IN, buf, REPORT_SIZE, ctypes.byref(transferred), timeout_ms
        )
        if rc == -7:
            return None
        if rc != 0:
            raise RuntimeError(f"libusb interrupt read failed: {rc}")
        return bytes(buf[: transferred.value])

    def _interrupt_write(self, chunk: bytes, timeout_ms: int = 1000) -> None:
        buf = (ctypes.c_ubyte * len(chunk)).from_buffer_copy(chunk)
        transferred = ctypes.c_int()
        rc = self._lib.libusb_interrupt_transfer(
            self._handle, USB_EP_OUT, buf, len(chunk), ctypes.byref(transferred), timeout_ms
        )
        if rc != 0:
            raise RuntimeError(f"libusb interrupt write failed: {rc}")
        if transferred.value != len(chunk):
            raise RuntimeError(f"short libusb write: {transferred.value}/{len(chunk)}")

    def drain(self) -> None:
        while self._interrupt_read(10):
            pass

    def write_frame(self, frame: bytes) -> None:
        # The Android app sends raw USB interrupt transfers in chunks of up to
        # 0x41 bytes, not hidraw-style fixed 64-byte reports.
        for offset in range(0, len(frame), 0x41):
            self._interrupt_write(frame[offset : offset + 0x41])
            time.sleep(0.064)

    def read_frames(self, timeout: float = 5.0, stop_when: StopWhen | None = None) -> list[tuple[int, bytes, bool]]:
        frames: list[tuple[int, bytes, bool]] = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
            chunk = self._interrupt_read(min(50, remaining_ms))
            if not chunk:
                continue
            if self.verbose:
                print(f"raw: {hexdump(chunk)}")
            self._rx += chunk
            found, self._rx = parse_frames(self._rx)
            frames.extend(found)
            if stop_when and any(stop_when(cmd, payload, ok) for cmd, payload, ok in found):
                break
        return frames

    def transact(
        self, cmd: int, payload: bytes = b"", timeout: float = 5.0, stop_when: StopWhen | None = None
    ) -> list[tuple[int, bytes, bool]]:
        frame = make_frame(cmd, payload)
        print(f"tx: cmd=0x{cmd:04x} len={len(payload)} {hexdump(frame)}")
        self.drain()
        self.write_frame(frame)
        return self.read_frames(timeout, stop_when)


def cmd_list(_: argparse.Namespace) -> int:
    devices = find_devices()
    if not devices:
        print("No CYBDZKJ-BSJ/TCC-TSY-TBY hidraw device found.")
        return 1
    for device in devices:
        print(device)
    return 0


def open_reader(path_arg: str | None, verbose: bool = True, transport: str = "hidraw") -> Reader | LibusbReader:
    if transport == "libusb":
        return LibusbReader(verbose)
    path = Path(path_arg) if path_arg else (find_devices() or [None])[0]
    if path is None:
        raise RuntimeError("device not found; try --device /dev/hidrawN")
    try:
        return Reader(path, verbose)
    except PermissionError as exc:
        raise RuntimeError(f"permission denied for {path}; try sudo or a udev rule") from exc


def cmd_beep(args: argparse.Namespace) -> int:
    reader = open_reader(args.device, transport=args.transport)
    try:
        # Command 0x0055 is sent directly by the vendor app for beep mode.
        payload = bytes.fromhex("00 05 01 00" if args.mode == "on" else "01 01 02 00")
        frame = make_frame(0x0055, payload)
        print(f"tx: cmd=0x0055 len={len(payload)} {hexdump(frame)}")
        reader.write_frame(frame)
        reader.read_frames(args.timeout)
        return 0
    finally:
        reader.close()


def cmd_ntag_info(args: argparse.Namespace) -> int:
    reader = open_reader(args.device, transport=args.transport)
    try:
        # Vendor Ntag_GetInfo builds: count, short_count_flag, then uint32 page indexes.
        payload = bytes((1, 1)) + int(args.page).to_bytes(4, "little")
        frames = reader.transact(0x0083, payload, args.timeout)
        if not frames:
            print("no response")
            return 2
        for cmd, payload, ok in frames:
            print(f"frame: cmd=0x{cmd:04x} len={len(payload)} checksum_ok={ok}")
            print(f"payload: {hexdump(payload)}")
            if cmd == 0x0083 and len(payload) >= 4:
                status = int.from_bytes(payload[:4], "little")
                print(f"status_dword={status}")
        return 0
    finally:
        reader.close()


def get_ntag_info(reader: Reader, timeout: float = 5.5) -> tuple[int, bytes]:
    payload = bytes((1, 1)) + b"\x00\x00\x00\x00"
    frames = reader.transact(
        0x0083,
        payload,
        timeout,
        stop_when=lambda cmd, rsp, ok: cmd == 0x0083 and ok and len(rsp) >= 64,
    )
    last_status = None
    for cmd, rsp, ok in frames:
        if cmd != 0x0083 or not ok or len(rsp) < 4:
            continue
        last_status = int.from_bytes(rsp[:4], "little")
        if last_status == 4 and len(rsp) >= 64:
            tag_type = int.from_bytes(rsp[4:8], "little")
            if tag_type not in {3, 4, 5, 6}:
                raise RuntimeError(f"unsupported or unknown NTAG type {tag_type}")
            read_token = rsp[56:64]
            return tag_type, read_token
    if last_status is None:
        raise RuntimeError("could not identify NTAG")
    raise RuntimeError(f"no NTAG ready; reader status={last_status}")


def read_ntag(reader: Reader, tag_type: int, read_token: bytes, timeout: float) -> tuple[bytes | None, dict[int, bytes]]:
    payload = read_token + bytes((tag_type,)) + b"\x00" * 7
    frames = reader.transact(
        0x0081,
        payload,
        timeout,
        stop_when=lambda cmd, rsp, _ok: cmd == 0x0081 and len(rsp) >= 0x404,
    )
    pages: dict[int, bytes] = {}
    dump = None
    for cmd, rsp, ok in frames:
        if cmd == 0x0085 and ok and len(rsp) == 6:
            page = rsp[0]
            state = rsp[1]
            data = rsp[2:6]
            if state == 1:
                pages[page] = data
        elif cmd == 0x0081 and len(rsp) >= 4:
            dump = rsp
    if dump is not None and len(dump) >= 0x404:
        # Final read response layout matches the vendor NTAG table:
        # uint32 status, 0x400 bytes page data, then 0x100 bytes page states.
        for page in range(0x100):
            pages.setdefault(page, dump[4 + page * 4 : 8 + page * 4])
    return dump, pages


def contiguous_user_data(pages: dict[int, bytes]) -> bytes:
    chunks = []
    for page in range(4, 0x100):
        data = pages.get(page)
        if data is None:
            break
        chunks.append(data)
    return b"".join(chunks)


def read_ntag_url_fast(reader: Reader, tag_type: int, read_token: bytes, timeout: float) -> tuple[str, dict[int, bytes]]:
    pages: dict[int, bytes] = {}

    def decoded_url() -> str | None:
        data = contiguous_user_data(pages)
        if not data:
            return None
        try:
            return decode_ndef_uri_complete(data)
        except RuntimeError as exc:
            # While streaming page frames, "no NDEF URI TLV found" can simply
            # mean the TLV terminator/record has not arrived yet.
            if "no NDEF URI TLV found" in str(exc):
                return None
            raise

    def stop_when_url_complete(cmd: int, rsp: bytes, ok: bool) -> bool:
        if cmd == 0x0085 and ok and len(rsp) == 6 and rsp[1] == 1:
            pages[rsp[0]] = rsp[2:6]
            return decoded_url() is not None
        if cmd == 0x0081 and len(rsp) >= 0x404:
            for page in range(0x100):
                pages.setdefault(page, rsp[4 + page * 4 : 8 + page * 4])
            return decoded_url() is not None
        return False

    payload = read_token + bytes((tag_type,)) + b"\x00" * 7
    frames = reader.transact(0x0081, payload, timeout, stop_when=stop_when_url_complete)
    for cmd, rsp, ok in frames:
        if cmd == 0x0085 and ok and len(rsp) == 6 and rsp[1] == 1:
            pages[rsp[0]] = rsp[2:6]
        elif cmd == 0x0081 and len(rsp) >= 0x404:
            for page in range(0x100):
                pages.setdefault(page, rsp[4 + page * 4 : 8 + page * 4])

    url = decoded_url()
    if url is None:
        raise RuntimeError("could not read a complete NDEF URI TLV")
    return url, pages


def cmd_ntag_read(args: argparse.Namespace) -> int:
    reader = open_reader(args.device, verbose=args.verbose, transport=args.transport)
    try:
        tag_type, read_token = get_ntag_info(reader, args.info_timeout)
        dump, pages = read_ntag(reader, tag_type, read_token, args.timeout)

        if dump is None and not pages:
            print("no NTAG read data received")
            return 2

        if dump is not None:
            print(f"ntag_type={tag_type} final_dump_len={len(dump)}")
            if args.out:
                Path(args.out).write_bytes(dump)
                print(f"wrote {args.out}")
        print(f"pages_read={len(pages)}")
        if args.pages:
            start_page = 0 if args.start_page is None else args.start_page
            end_page = 0xFF if args.end_page is None else args.end_page
            for page in sorted(p for p in pages if start_page <= p <= end_page):
                print(f"{page:03d}: {hexdump(pages[page])}")
        return 0
    finally:
        reader.close()


def cmd_ntag_format(args: argparse.Namespace) -> int:
    if not args.yes:
        raise RuntimeError("format is destructive; pass --yes for a disposable blank tag")
    reader = open_reader(args.device, verbose=args.verbose, transport=args.transport)
    try:
        tag_type, read_token = get_ntag_info(reader)
        frames = reader.transact(0x0084, read_token, args.timeout)
        if not frames:
            print("error: no format response received", file=sys.stderr)
            return 1
        print(f"ntag_type={tag_type}")
        rc = 0
        for cmd, rsp, ok in frames:
            print(f"frame: cmd=0x{cmd:04x} len={len(rsp)} checksum_ok={ok}")
            if cmd == 0x0084 and len(rsp) >= 4:
                status = int.from_bytes(rsp[:4], "little")
                print(f"status_dword={status}")
                if status != 0:
                    rc = 1
        return rc
    finally:
        reader.close()


def cmd_ntag_write_url(args: argparse.Namespace) -> int:
    reader = open_reader(args.device, verbose=args.verbose, transport=args.transport)
    try:
        ndef_tlv = make_ndef_tlv(make_ndef_url(args.url))
        pages_needed = (len(ndef_tlv) + 3) // 4
        if pages_needed > 0x80:
            raise RuntimeError("URL is too long for NTAG user memory")

        tag_type, read_token = get_ntag_info(reader)
        dump, pages = read_ntag(reader, tag_type, read_token, args.timeout)
        if not pages:
            raise RuntimeError("could not read existing tag pages before writing")

        first_user_page = 4
        last_page = first_user_page + pages_needed - 1
        cc_page = pages.get(3, b"\x00" * 4)
        cc_valid = len(cc_page) == 4 and cc_page[0] == 0xE1 and cc_page[1] == 0x10
        init_cc = False
        if not cc_valid:
            if not args.init_ndef:
                raise RuntimeError(
                    f"tag has no Type 2 CC on page 3 ({hexdump(cc_page)}); "
                    "rerun with --init-ndef only on a disposable blank tag"
                )
            init_cc = True
        existing = b"".join(pages.get(page, b"\x00" * 4) for page in range(first_user_page, last_page + 1))
        looks_empty = existing.rstrip(b"\x00") in {b"", b"\x03", b"\x03\x00", b"\x03\x00\xfe"}
        if not args.force and not looks_empty:
            raise RuntimeError(
                "tag user area is not empty; rerun with --force only if this is a disposable blank tag"
            )

        if args.dry_run:
            print(f"ntag_type={tag_type} pages_to_write={first_user_page}-{last_page}")
            if init_cc:
                print(f"init_cc_page_3: {hexdump(default_type2_cc(tag_type))}")
            print(f"ndef_tlv: {hexdump(ndef_tlv)}")
            return 0

        table = bytearray(0x500)
        for page, data in pages.items():
            if 0 <= page < 0x100 and len(data) == 4:
                table[page * 4 : page * 4 + 4] = data
        if init_cc:
            table[3 * 4 : 3 * 4 + 4] = default_type2_cc(tag_type)
            table[0x400 + 3] = 2
        padded = ndef_tlv.ljust(pages_needed * 4, b"\x00")
        for idx in range(pages_needed):
            page = first_user_page + idx
            table[page * 4 : page * 4 + 4] = padded[idx * 4 : idx * 4 + 4]
            table[0x400 + page] = 2

        payload = bytearray(0x530)
        payload[0:8] = read_token
        payload[8:12] = int(tag_type).to_bytes(4, "little")
        payload[12:16] = (1).to_bytes(4, "little")
        payload[0x30 : 0x30 + 0x400] = table[:0x400]
        payload[0x430 : 0x430 + 0x100] = table[0x400:0x500]

        frames = reader.transact(0x0082, bytes(payload), args.timeout)
        ok_pages = []
        err_pages = []
        final = None
        for cmd, rsp, ok in frames:
            if cmd == 0x0085 and ok and len(rsp) == 6:
                page, state = rsp[0], rsp[1]
                if page in range(first_user_page, last_page + 1):
                    if state == 1:
                        ok_pages.append(page)
                    elif state == 4:
                        err_pages.append(page)
            elif cmd == 0x0082:
                final = rsp
        print(f"ntag_type={tag_type} requested_pages={first_user_page}-{last_page}")
        print(f"write_ok_pages={sorted(set(ok_pages))}")
        print(f"write_err_pages={sorted(set(err_pages))}")
        if final is not None:
            print(f"final_response_len={len(final)}")
        if final is None and not ok_pages and not err_pages:
            print("error: no write response received", file=sys.stderr)
            return 1
        return 1 if err_pages else 0
    finally:
        reader.close()


def cmd_ntag_read_url(args: argparse.Namespace) -> int:
    reader = open_reader(args.device, verbose=args.verbose, transport=args.transport)
    try:
        total_start = time.perf_counter()
        info_start = time.perf_counter()
        tag_type, read_token = get_ntag_info(reader)
        info_elapsed = time.perf_counter() - info_start

        read_start = time.perf_counter()
        if args.mode == "fast":
            url, pages = read_ntag_url_fast(reader, tag_type, read_token, args.timeout)
            dump = None
        else:
            dump, pages = read_ntag(reader, tag_type, read_token, args.timeout)
            if dump is None and not pages:
                raise RuntimeError("could not read tag pages")
            decode_start = time.perf_counter()
            url = decode_ndef_uri(b"".join(pages.get(page, b"\x00" * 4) for page in range(4, 0x100)))
            decode_elapsed = time.perf_counter() - decode_start
        read_elapsed = time.perf_counter() - read_start
        total_elapsed = time.perf_counter() - total_start

        print(f"ntag_type={tag_type}")
        print(f"url={url}")
        if args.timing:
            if args.mode == "fast":
                print(
                    f"timing: mode=fast info={info_elapsed:.3f}s read_until_url={read_elapsed:.3f}s "
                    f"total={total_elapsed:.3f}s pages={len(pages)}"
                )
            else:
                print(
                    f"timing: mode=full info={info_elapsed:.3f}s read_full={read_elapsed:.3f}s "
                    f"decode={decode_elapsed:.3f}s total={total_elapsed:.3f}s pages={len(pages)} "
                    f"final_dump={'yes' if dump is not None else 'no'}"
                )
        if args.expect and url != args.expect:
            print(f"expected={args.expect}", file=sys.stderr)
            return 1
        return 0
    finally:
        reader.close()


def cmd_raw(args: argparse.Namespace) -> int:
    reader = open_reader(args.device, transport=args.transport)
    try:
        payload = bytes.fromhex(args.payload_hex) if args.payload_hex else b""
        frames = reader.transact(int(args.cmd, 0), payload, args.timeout)
        for cmd, payload, ok in frames:
            print(f"frame: cmd=0x{cmd:04x} len={len(payload)} checksum_ok={ok}")
            print(f"payload: {hexdump(payload)}")
        return 0 if frames else 2
    finally:
        reader.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--device", help="hidraw path, defaults to auto-detect")
    parser.add_argument("--transport", choices=("hidraw", "libusb"), default="hidraw")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list").set_defaults(func=cmd_list)

    beep = sub.add_parser("beep")
    beep.add_argument("mode", choices=("on", "off"), nargs="?", default="on")
    beep.add_argument("--timeout", type=float, default=0.5)
    beep.set_defaults(func=cmd_beep)

    ntag = sub.add_parser("ntag-info")
    ntag.add_argument("--page", type=int, default=0)
    ntag.add_argument("--timeout", type=float, default=5.5)
    ntag.set_defaults(func=cmd_ntag_info)

    ntag_read = sub.add_parser("ntag-read")
    ntag_read.add_argument("--timeout", type=float, default=8.0)
    ntag_read.add_argument("--out", help="write final dump payload to a file")
    ntag_read.add_argument("--pages", action="store_true", help="print per-page data")
    ntag_read.add_argument("--start-page", type=int, help="first page to print with --pages")
    ntag_read.add_argument("--end-page", type=int, help="last page to print with --pages")
    ntag_read.add_argument("--verbose", action="store_true", help="print raw hidraw reports")
    ntag_read.set_defaults(func=cmd_ntag_read)

    ntag_format = sub.add_parser("ntag-format")
    ntag_format.add_argument("--yes", action="store_true", help="confirm destructive format on current tag")
    ntag_format.add_argument("--timeout", type=float, default=12.0)
    ntag_format.add_argument("--verbose", action="store_true", help="print raw transport data")
    ntag_format.set_defaults(func=cmd_ntag_format)

    write_url = sub.add_parser("ntag-write-url")
    write_url.add_argument("url")
    write_url.add_argument("--timeout", type=float, default=8.0)
    write_url.add_argument("--force", action="store_true", help="write even when user area is not empty")
    write_url.add_argument("--init-ndef", action="store_true", help="initialize Type 2 CC page on disposable blanks")
    write_url.add_argument("--dry-run", action="store_true", help="build payload but do not write")
    write_url.add_argument("--verbose", action="store_true", help="print raw hidraw reports")
    write_url.set_defaults(func=cmd_ntag_write_url)

    read_url = sub.add_parser("ntag-read-url")
    read_url.add_argument("--expect", help="return non-zero unless the tag URL matches")
    read_url.add_argument("--info-timeout", type=float, default=1.0)
    read_url.add_argument("--timeout", type=float, default=12.0)
    read_url.add_argument("--mode", choices=("full", "fast"), default="fast")
    read_url.add_argument("--timing", action="store_true", help="print phase timings")
    read_url.add_argument("--verbose", action="store_true", help="print raw hidraw reports")
    read_url.set_defaults(func=cmd_ntag_read_url)

    raw = sub.add_parser("raw")
    raw.add_argument("cmd", help="command, e.g. 0x0083")
    raw.add_argument("payload_hex", nargs="?", default="")
    raw.add_argument("--timeout", type=float, default=5.5)
    raw.set_defaults(func=cmd_raw)

    args = parser.parse_args()
    try:
        return args.func(args)
    except BrokenPipeError:
        return 1
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        if exc.errno == errno.EACCES:
            print(f"error: permission denied; try sudo or a udev rule", file=sys.stderr)
            return 1
        raise


if __name__ == "__main__":
    raise SystemExit(main())
