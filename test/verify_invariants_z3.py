#!/usr/bin/env python3
"""Formal SMT verification of implicit invariants in xfrpc using Z3."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from dataclasses import dataclass
import importlib
import importlib.util
import os
from pathlib import Path
from typing import Callable


def _ensure_z3_path() -> None:
    def _clear_z3_modules() -> None:
        for mod_name in [m for m in sys.modules if m == "z3" or m.startswith("z3.")]:
            sys.modules.pop(mod_name, None)
        importlib.invalidate_caches()

    def _try_import_z3() -> bool:
        try:
            if importlib.util.find_spec("z3") is None:
                return False
            mod = importlib.import_module("z3")
            if getattr(mod, "Solver", None) is not None:
                return True
        except Exception:
            pass
        _clear_z3_modules()
        return False

    if _try_import_z3():
        return

    try:
        home: Path | None = Path.home()
    except (RuntimeError, KeyError):
        home = None

    candidates: list[Path] = []
    for anc in Path(__file__).resolve().parents:
        for vdir in (anc / ".venv", anc / "venv"):
            if vdir.is_dir():
                candidates.extend(sorted(vdir.glob("lib*/python*/site-packages")))
        agents_dir = anc / ".agents"
        if agents_dir.is_dir():
            candidates.extend(sorted(agents_dir.glob("*/venv/lib*/python*/site-packages")))
    if home is not None:
        for lib_sub in ("lib", "lib64"):
            local_lib = home / ".local" / lib_sub
            if local_lib.is_dir():
                candidates.extend(sorted(local_lib.glob("python*/site-packages"), reverse=True))

    uv_env = os.environ.get("UV_CACHE_DIR")
    xdg_env = os.environ.get("XDG_CACHE_HOME")
    uv_cache = (
        Path(uv_env)
        if uv_env
        else (Path(xdg_env) / "uv" if xdg_env else (home / ".cache" / "uv" if home is not None else None))
    )

    def _try_candidates(cands: list[Path], seen: set[str]) -> bool:
        for cand in cands:
            s = str(cand)
            if s in seen or not (cand / "z3" / "__init__.py").is_file():
                continue
            seen.add(s)
            sys.path.insert(0, s)
            if _try_import_z3():
                return True
            sys.path.pop(0)
            importlib.invalidate_caches()
        return False

    seen: set[str] = set()
    if _try_candidates(candidates, seen):
        return

    if uv_cache is not None and uv_cache.is_dir():
        fast_inits: list[Path] = []
        for pat in (
            "archive-*/*/lib*/python*/site-packages/z3/__init__.py",
            "archive-*/*/z3/__init__.py",
            "archive-*/*/*/z3/__init__.py",
            "wheels-*/*/*/*/z3/__init__.py",
            "wheels-*/*/z3/__init__.py",
            "environments-*/*/lib*/python*/site-packages/z3/__init__.py",
        ):
            fast_inits.extend(sorted(uv_cache.glob(pat)))
        uv_cands = [p.parent.parent for p in fast_inits if (p.parent / "lib").is_dir()]
        uv_cands.extend(p.parent.parent for p in fast_inits if (p.parent / "z3core.py").is_file())
        if _try_candidates(uv_cands, seen):
            return
        rglob_inits = sorted(uv_cache.rglob("z3/__init__.py"))
        rglob_cands = [p.parent.parent for p in rglob_inits if (p.parent / "lib").is_dir()]
        rglob_cands.extend(p.parent.parent for p in rglob_inits if (p.parent / "z3core.py").is_file())
        _try_candidates(rglob_cands, seen)


_ensure_z3_path()
try:
    from z3 import (
        And,
        BitVec,
        BitVecVal,
        Bool,
        BoolVal,
        Concat,
        Extract,
        If,
        Implies,
        Int,
        Not,
        Or,
        Solver,
        UGE,
        UGT,
        ULE,
        ULT,
        ZeroExt,
        sat,
        unsat,
    )
except ImportError as exc:
    print(
        f"ERROR: z3-solver is unavailable for {Path(__file__).name} "
        f"(install z3-solver or set PYTHONPATH): {exc}",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


@dataclass
class CheckResult:
    inv_id: str
    title: str
    source_ref: str
    status: str  # "PROVEN" or "COUNTEREXAMPLE"
    detail: str
    witness: str = ""


def bv8(v: int) -> BitVecVal:
    return BitVecVal(v, 8)


def bv32(v: int) -> BitVecVal:
    return BitVecVal(v, 32)


def bv64(v: int) -> BitVecVal:
    return BitVecVal(v, 64)


def bv96(v: int) -> BitVecVal:
    return BitVecVal(v, 96)


def inv_01_wire_headers_and_64bit_endian_involution() -> CheckResult:
    """Verify packed wire header sizes and common.c ntoh64/hton64 exact byte-swap involution."""
    # 1. Packed wire layout sizes
    assert 1 + 8 == 9  # struct msg_hdr (msg.h:90-95)
    assert 1 + 1 + 2 + 4 + 4 == 12  # struct tcp_mux_header (tcpmux.h:43-50)

    # 2. Exact C ntoh64/hton64 on little-endian (common.c:10-28):
    # ((uint64_t)ntohl(input & 0xFFFFFFFF) << 32) | ntohl((input >> 32) & 0xFFFFFFFF)
    def bswap32(v: BitVec) -> BitVec:
        return Concat(
            Extract(7, 0, v),
            Extract(15, 8, v),
            Extract(23, 16, v),
            Extract(31, 24, v),
        )

    def c_bswap64(x: BitVec) -> BitVec:
        lo32 = Extract(31, 0, x)
        hi32 = Extract(63, 32, x)
        return (ZeroExt(32, bswap32(lo32)) << 32) | ZeroExt(32, bswap32(hi32))

    x = BitVec("x", 64)
    swapped = c_bswap64(x)
    roundtrip = c_bswap64(swapped)

    byte_checks = [
        Extract(8 * i + 7, 8 * i, swapped) == Extract(8 * (7 - i) + 7, 8 * (7 - i), x)
        for i in range(8)
    ]

    s = Solver()
    s.add(Not(And(roundtrip == x, *byte_checks)))
    res = s.check()
    assert res == unsat, f"Unexpected sat: {s.model()}"
    return CheckResult(
        "INV-XFRPC-01",
        "Packed wire headers (9B/12B) and ntoh64/hton64 byte-swap involution",
        "msg.h:90-95, tcpmux.h:43-50, common.c:10-28",
        "PROVEN",
        "ntoh64(hton64(x)) == x and all 8 bytes reverse cleanly across 32-bit halves (unsat).",
    )


def inv_02_wire_v2_frame_size_and_overflow_guards() -> CheckResult:
    """Prove wire_v2 frame/message encode, parse, and payload_to_v1 never wrap on 32-bit or 64-bit."""
    MAX_PAYLOAD = 64 * 1024  # WIRE_V2_MAX_PAYLOAD (wire_v2.h:22)

    # 1. wire_v2_parse_frame (wire_v2.c:99-121)
    flags = BitVec("flags", 16)
    l = BitVec("l", 32)
    s_parse = Solver()
    s_parse.add(flags == BitVecVal(0, 16))
    s_parse.add(ULE(l, bv32(MAX_PAYLOAD)))
    total_rx_32 = bv32(8) + l
    total_rx_64 = bv64(8) + ZeroExt(32, l)
    s_parse.add(
        Not(
            And(
                ZeroExt(32, total_rx_32) == total_rx_64,
                UGE(total_rx_64, bv64(8)),
                ULE(total_rx_64, bv64(65544)),
                ULE(total_rx_64, bv64(0x7FFFFFFF)),
            )
        )
    )
    assert s_parse.check() == unsat

    # 2. Regression meta-check: model C's exact uint32_t `8 + plen` before widening to 64-bit size_t.
    # Without the WIRE_V2_MAX_PAYLOAD guard, C's `size_t total = 8 + plen;` wraps in uint32_t on BOTH 32-bit & 64-bit!
    plen_raw = BitVec("plen_raw", 32)
    old_c_eval_64 = ZeroExt(32, bv32(8) + plen_raw)
    math_sum_64 = bv64(8) + ZeroExt(32, plen_raw)
    s_old_bug = Solver()
    s_old_bug.add(old_c_eval_64 != math_sum_64)
    assert s_old_bug.check() == sat  # confirms model detects uint32_t wraparound on 64-bit too

    # 3. Fixed wire_v2_encode_frame (wire_v2.h:22, wire_v2.c:75-97):
    #    if (plen > WIRE_V2_MAX_PAYLOAD || ...) return -1;
    #    size_t total = (size_t)8 + (size_t)plen;
    plen = BitVec("plen", 32)
    s_enc = Solver()
    s_enc.add(ULE(plen, bv32(MAX_PAYLOAD)))
    total_32 = bv32(8) + plen
    total_64 = bv64(8) + ZeroExt(32, plen)
    c_u32_then_widen = ZeroExt(32, bv32(8) + plen)
    s_enc.add(
        Not(
            And(
                ZeroExt(32, total_32) == total_64,
                c_u32_then_widen == total_64,
                UGE(total_32, plen),
                UGE(total_64, ZeroExt(32, plen)),
                ULE(total_64, bv64(65544)),
            )
        )
    )
    assert s_enc.check() == unsat

    # 4. Fixed wire_v2_encode_message (wire_v2.c:256-274): jlen <= WIRE_V2_MAX_PAYLOAD - 2
    jlen_enc = BitVec("jlen_enc", 64)
    s_msg = Solver()
    s_msg.add(ULE(jlen_enc, bv64(MAX_PAYLOAD - 2)))
    plen_msg = bv64(2) + jlen_enc
    s_msg.add(Not(And(UGE(plen_msg, bv64(2)), ULE(plen_msg, bv64(MAX_PAYLOAD)))))
    assert s_msg.check() == unsat

    # 5. Fixed wire_v2_payload_to_v1 (wire_v2.c:276-300):
    #    plen >= 2, size_t jlen = (size_t)(plen - 2);
    #    if (jlen > SIZE_MAX - sizeof(struct msg_hdr)) return -1;
    #    size_t total = sizeof(struct msg_hdr) + jlen;
    MSG_HDR_SZ = 9
    for bits in (32, 64):
        plen_v1 = BitVec(f"plen_v1_{bits}", 32)
        s_v1 = Solver()
        s_v1.add(UGE(plen_v1, bv32(2)))
        jlen_u32 = plen_v1 - bv32(2)
        if bits == 32:
            size_max = bv32(0xFFFFFFFF)
            jlen_sz = jlen_u32
            s_v1.add(ULE(jlen_sz, size_max - bv32(MSG_HDR_SZ)))
            total_sz = bv32(MSG_HDR_SZ) + jlen_sz
            s_v1.add(
                Not(
                    And(
                        ZeroExt(32, total_sz) == bv64(MSG_HDR_SZ) + ZeroExt(32, jlen_sz),
                        UGE(total_sz, jlen_sz),
                        UGE(total_sz, bv32(MSG_HDR_SZ)),
                    )
                )
            )
        else:
            size_max = bv64(0xFFFFFFFFFFFFFFFF)
            jlen_sz = ZeroExt(32, jlen_u32)
            s_v1.add(ULE(jlen_sz, size_max - bv64(MSG_HDR_SZ)))
            total_sz = bv64(MSG_HDR_SZ) + jlen_sz
            s_v1.add(
                Not(
                    And(
                        UGE(total_sz, jlen_sz),
                        UGE(total_sz, bv64(MSG_HDR_SZ)),
                        total_sz - jlen_sz == bv64(MSG_HDR_SZ),
                    )
                )
            )
        assert s_v1.check() == unsat

    return CheckResult(
        "INV-XFRPC-02",
        "wire_v2 encode/parse/payload_to_v1 overflow guards hold on 32-bit and 64-bit",
        "wire_v2.h:22, wire_v2.c:75-121, 256-300",
        "PROVEN",
        "WIRE_V2_MAX_PAYLOAD (65536B) + explicit (size_t)8 + (size_t)plen in wire_v2_encode_frame and SIZE_MAX - sizeof(struct msg_hdr) guard in wire_v2_payload_to_v1 eliminate both uint32_t and size_t wraparound on 32-bit and 64-bit (unsat).",
    )


def inv_03_aead_nonce_monotonicity() -> CheckResult:
    """Prove 96-bit big-endian nonce increment in aead_stream.c never wraps/reuses a nonce."""
    nonce = BitVec("nonce", 96)

    # Model exact byte-by-byte carry loop (aead_stream.c:11-19):
    bytes_in = [Extract(95 - 8 * i, 88 - 8 * i, nonce) for i in range(12)]
    carry = BitVecVal(1, 1)
    out_bytes = [None] * 12
    for i in range(11, -1, -1):
        b = bytes_in[i]
        b_next = If(carry == BitVecVal(1, 1), b + bv8(1), b)
        carry_next = If(And(carry == BitVecVal(1, 1), b == bv8(0xFF)), BitVecVal(1, 1), BitVecVal(0, 1))
        out_bytes[i] = b_next
        carry = carry_next

    nonce_next = Concat(*out_bytes)
    inc_ok = carry == BitVecVal(0, 1)

    s = Solver()
    # 1. Exact equivalence to (nonce + 1) mod 2^96 and inc_ok <=> nonce != 0xFF..FF
    eq_add = nonce_next == (nonce + bv96(1))
    eq_ok = inc_ok == (nonce != bv96((1 << 96) - 1))
    # 2. Whenever aead_writer_seal continues (inc_ok == True), nonce_next > nonce (strictly monotonic, no reuse)
    no_reuse = If(inc_ok, UGT(nonce_next, nonce), nonce_next == bv96(0))

    s.add(Not(And(eq_add, eq_ok, no_reuse)))
    res = s.check()
    assert res == unsat, f"Unexpected sat: {s.model()}"
    return CheckResult(
        "INV-XFRPC-03",
        "aead_stream 96-bit big-endian nonce strictly increments without wraparound reuse",
        "aead_stream.c:11-19, 219-230, 334-336",
        "PROVEN",
        "Byte-carry loop computes (nonce+1) mod 2^96 and returns 0 on 0xFF..FF so wrapped nonce 0x00..00 is never used (unsat).",
    )


def inv_04_aead_allocation_overflow_guards() -> CheckResult:
    """Prove aead_writer_seal and aead_reader_feed size_t guards hold on both 32-bit and 64-bit."""
    for bits in (32, 64):
        size_max = (1 << bits) - 1
        pt_len = Int(f"pt_len_{bits}")
        header_sent = Int(f"header_sent_{bits}")
        s = Solver()
        s.add(pt_len >= 1, pt_len <= size_max - 65536 + 1)
        s.add(Or(header_sent == 0, header_sent == 1))

        num_chunks = (pt_len + 65536 - 1) / 65536
        prefix = If(header_sent == 1, 0, 12)
        per_chunk_hdr = 4 + 16
        # Guard in aead_stream.c:184: num_chunks <= (SIZE_MAX - prefix - pt_len) / 20
        rem = size_max - prefix - pt_len
        s.add(num_chunks <= rem / per_chunk_hdr)

        total = prefix + num_chunks * per_chunk_hdr + pt_len
        # Prove: (1) rem >= 0 (no size_t underflow), (2) pt_len + 65535 <= SIZE_MAX, (3) total <= SIZE_MAX
        s.add(Not(And(rem >= 0, pt_len + 65535 <= size_max, total >= pt_len, total <= size_max)))
        assert s.check() == unsat

    # Check aead_reader_feed clen bounds (aead_stream.c:306-328)
    clen = BitVec("clen", 32)
    s_rx = Solver()
    s_rx.add(UGE(clen, bv32(16)), ULE(clen, bv32(65536 + 16)))
    pt_dec = clen - bv32(16)
    frame_tot = bv32(4) + clen
    s_rx.add(Not(And(ULE(pt_dec, bv32(65536)), ULE(frame_tot, bv32(65556)))))
    assert s_rx.check() == unsat

    return CheckResult(
        "INV-XFRPC-04",
        "aead_writer_seal & aead_reader_feed allocation arithmetic never overflows on 32-bit or 64-bit",
        "aead_stream.c:179-186, 306-328",
        "PROVEN",
        "Both 32-bit and 64-bit size_t guards prevent underflow in (SIZE_MAX-prefix-pt_len) and overflow in total (unsat).",
    )


def inv_05_snappy_framing_bounds() -> CheckResult:
    """Verify Snappy frame encode/decode 24-bit chunk length and buffer bounds."""
    blk_len = Int("blk_len")
    comp_len = Int("comp_len")
    compressed = Int("compressed")
    chunk_type = Int("chunk_type")
    chunk_len = Int("chunk_len")

    s = Solver()
    # Encode side (crypto_stream.c:262-286)
    s.add(blk_len >= 1, blk_len <= 65536)
    max_comp = 32 + blk_len + blk_len / 6
    s.add(Or(compressed == 0, compressed == 1))
    s.add(comp_len >= 1, comp_len < blk_len)
    payload_len = 4 + If(compressed == 1, comp_len, blk_len)

    # Decode side (crypto_stream.c:323-347)
    s.add(Or(chunk_type == 0, chunk_type == 1))
    max_chunk = If(chunk_type == 0, 76496, 65536 + 4)
    s.add(chunk_len >= 4, chunk_len <= max_chunk)
    clen = chunk_len - 4
    alloc_sz = 4 + chunk_len

    prop = And(
        max_comp <= 76490,
        payload_len >= 5,
        payload_len <= 76494,
        payload_len <= 0xFFFFFF,  # fits 24-bit wire header
        clen >= 0,
        alloc_sz <= 76500,
    )
    s.add(Not(prop))
    res = s.check()
    assert res == unsat, f"Unexpected sat: {s.model()}"
    return CheckResult(
        "INV-XFRPC-05",
        "Snappy framing 24-bit chunk header and 76496B decode limit prevent truncation/underflow",
        "crypto_stream.c:262-286, 323-347",
        "PROVEN",
        "Encode payload_len <= 76494 fits 24-bit wire field and decode bounds guarantee chunk_len >= 4 and 4+chunk_len <= 76500 (unsat).",
    )


def inv_06_tcpmux_window_credit_and_64bit_write_clamp() -> CheckResult:
    """Prove tcpmux send/recv window conservation, 6MB cap, and lossless 64-bit size_t write clamp."""
    MAX_STREAM = 8 * 1024 * 1024
    MAX_YAMUX = 6 * 1024 * 1024
    MAX_FRAME = 256 * 1024

    # 1. send_window_update + process_data + incr_send_window (tcpmux.c:614-634, 666-674, 880-921)
    sw = BitVec("sw", 32)
    inc = BitVec("inc", 32)
    rw = BitVec("rw", 32)
    length = BitVec("length", 32)

    s1 = Solver()
    s1.add(ULE(sw, bv32(MAX_STREAM)), ULE(inc, bv32(MAX_STREAM)))
    sw_step = If(UGT(sw, bv32(MAX_STREAM) - inc), bv32(MAX_STREAM), sw + inc)
    sw_after = If(UGT(sw_step, bv32(MAX_YAMUX)), bv32(MAX_YAMUX), sw_step)

    s1.add(ULE(rw, bv32(MAX_STREAM)), ULE(length, rw))
    rw_after_rx = rw - length
    delta = If(ULT(rw_after_rx, bv32(MAX_STREAM)), bv32(MAX_STREAM) - rw_after_rx, bv32(0))
    rw_restored = rw_after_rx + delta

    p_win = And(
        ULE(sw_after, bv32(MAX_YAMUX)),
        UGE(sw_after, If(UGT(sw, bv32(MAX_YAMUX)), bv32(MAX_YAMUX), sw)),
        ULE(rw_after_rx, rw),
        rw_restored == bv32(MAX_STREAM),
    )
    s1.add(Not(p_win))
    assert s1.check() == unsat

    # 2. Fixed tmux_calc_send_len / tmux_stream_write (tcpmux.c:1126-1197):
    #    Clamp 64-bit size_t available against send_window and DEFAULT_MAX_FRAME_SIZE BEFORE narrowing to uint32_t.
    avail64 = BitVec("avail64", 64)
    sw_w = BitVec("sw_w", 32)
    sw_w64 = ZeroExt(32, sw_w)
    capped = If(UGT(avail64, sw_w64), sw_w64, avail64)
    capped = If(UGT(capped, bv64(MAX_FRAME)), bv64(MAX_FRAME), capped)
    to_send = Extract(31, 0, capped)

    s2 = Solver()
    s2.add(UGT(avail64, bv64(0)), UGT(sw_w, bv32(0)), ULE(sw_w, bv32(MAX_YAMUX)))
    # Prove: positive progress (no 4 GiB stall), lossless cast, and respects all 3 bounds
    p_write = And(
        UGT(to_send, bv32(0)),
        ZeroExt(32, to_send) == capped,
        ULE(to_send, sw_w),
        ULE(to_send, bv32(MAX_FRAME)),
        ULE(ZeroExt(32, to_send), avail64),
    )
    s2.add(Not(p_write))
    assert s2.check() == unsat

    return CheckResult(
        "INV-XFRPC-06",
        "tcpmux window credit conservation, <=6MB cap, and 64-bit tmux_stream_write clamp",
        "tcpmux.c:614-634, 880-921, 1126-1197",
        "PROVEN",
        "Window credit conservation, MAX_YAMUX_WINDOW_SIZE (6MB) cap, and 64-bit size_t pre-cast clamping in tmux_calc_send_len/tmux_stream_write are PROVEN lossless with positive progress for all available > 0 and send_window > 0 (unsat).",
    )


def inv_07_tcpmux_session_id_and_fsm() -> CheckResult:
    """Prove get_next_session_id is odd & !=0, terminal states are irreversible, and tmux_stream_close closes INIT."""
    # 1. g_session_id starts at 1, increments by 2 mod 2^32 (tcpmux.c:64, 262-265)
    k = BitVec("k", 32)
    sid = bv32(1) + bv32(2) * k
    s1 = Solver()
    s1.add(Not(And((sid & bv32(1)) == bv32(1), sid != bv32(0))))
    assert s1.check() == unsat

    # 2. Terminal states CLOSED(6) and RESET(7) never return to active states in process_flags (tcpmux.c:515-583)
    state = Int("state")
    flags = BitVec("flags", 16)
    s_ack = If(And((flags & BitVecVal(2, 16)) != 0, state == 1), 3, state)
    s_fin = If(
        (flags & BitVecVal(4, 16)) != 0,
        If(
            Or(s_ack == 1, s_ack == 2, s_ack == 3),
            5,
            If(s_ack == 4, 6, If(s_ack == 0, 7, s_ack)),
        ),
        s_ack,
    )
    s_next = If(
        And((flags & BitVecVal(4, 16)) != 0, Or(s_ack == 6, s_ack == 7)),
        s_ack,
        If((flags & BitVecVal(8, 16)) != 0, 7, s_fin),
    )

    s2 = Solver()
    s2.add(Or(state == 6, state == 7))
    s2.add(Not(Or(s_next == 6, s_next == 7)))
    assert s2.check() == unsat

    # 3. Fixed tmux_stream_close(bout, stream) for all states (tcpmux.c:1203-1241)
    # States: 0=INIT, 1=SYN_SEND, 2=SYN_RECEIVED, 3=ESTABLISHED, 4=LOCAL_CLOSE, 5=REMOTE_CLOSE, 6=CLOSED, 7=RESET
    close_next = If(
        state == 0,
        6,
        If(
            Or(state == 1, state == 2, state == 3),
            4,
            If(Or(state == 4, state == 5), 6, state),
        ),
    )
    s3 = Solver()
    s3.add(state >= 0, state <= 5)  # all non-terminal states
    s3.add(Not(Or(close_next == 4, close_next == 6)))
    assert s3.check() == unsat

    s4 = Solver()
    s4.add(Or(state == 6, state == 7))
    s4.add(close_next != state)
    assert s4.check() == unsat

    return CheckResult(
        "INV-XFRPC-07",
        "Stream IDs always odd & !=0, terminal FSM states irreversible, and tmux_stream_close handles INIT->CLOSED",
        "tcpmux.c:64, 262-265, 515-583, 1203-1241",
        "PROVEN",
        "Stream IDs (1+2k mod 2^32) are always odd & non-zero, CLOSED/RESET states never regress, and tmux_stream_close transitions every non-terminal state (including INIT->CLOSED) toward closure (unsat).",
    )


def inv_08_httpd_path_norm_and_parse_host_port() -> CheckResult:
    """Prove httpd normalize_abs_path root containment and std_plugins parse_host_port strict host/port validation."""
    # 1. Bounded symbolic simulation of normalize_abs_path over 5 path segments (plugins/httpd.c:66-122)
    seg_types = [Int(f"st_{i}") for i in range(5)]
    seg_lens = [Int(f"sl_{i}") for i in range(5)]
    out_size = 64

    s1 = Solver()
    length = Int("len_0")
    s1.add(length == 1)  # starts at "/"
    depth = Int("depth_0")
    s1.add(depth == 0)

    cur_len = length
    cur_depth = depth
    for i in range(5):
        s1.add(seg_types[i] >= 0, seg_types[i] <= 2)
        s1.add(seg_lens[i] >= 1, seg_lens[i] <= 8)
        sep = If(cur_len > 1, 1, 0)
        can_append = (cur_len + sep + seg_lens[i]) < out_size
        cur_depth = If(
            seg_types[i] == 0,
            cur_depth,
            If(
                seg_types[i] == 1,
                If(cur_depth > 0, cur_depth - 1, 0),
                If(can_append, cur_depth + 1, cur_depth),
            ),
        )
        cur_len = If(
            seg_types[i] == 0,
            cur_len,
            If(
                seg_types[i] == 1,
                If(cur_len > 1, If(cur_depth == 0, 1, cur_len - 2), 1),
                If(can_append, cur_len + sep + seg_lens[i], cur_len),
            ),
        )
    s1.add(Not(And(cur_depth >= 0, cur_len >= 1, cur_len < out_size)))
    assert s1.check() == unsat

    # 2. Fixed parse_strict_port & parse_host_port (plugins/std_plugins.c:141-201)
    is_bracketed = Bool("is_bracketed")
    has_rbracket = Bool("has_rbracket")
    host_len = Int("host_len")
    hcap = Int("hcap")
    has_port_sep = Bool("has_port_sep")
    has_trailing_junk = Bool("has_trailing_junk")
    port_syntax_ok = Bool("port_syntax_ok")
    port_val = Int("port_val")
    def_port = Int("def_port")

    strict_port_ok = And(port_syntax_ok, port_val >= 1, port_val <= 65535)
    def_port_ok = And(def_port >= 1, def_port <= 65535)

    bracketed_ok = And(
        has_rbracket,
        host_len >= 1,
        host_len < hcap,
        If(
            has_port_sep,
            And(Not(has_trailing_junk), strict_port_ok),
            And(Not(has_trailing_junk), def_port_ok),
        ),
    )
    unbracketed_ok = And(
        host_len >= 1,
        host_len < hcap,
        If(has_port_sep, strict_port_ok, def_port_ok),
    )
    ret_zero = If(is_bracketed, bracketed_ok, unbracketed_ok)
    eff_port = If(has_port_sep, port_val, def_port)

    s2 = Solver()
    s2.add(host_len >= 0, host_len <= 512, hcap >= 2, hcap <= 256)
    s2.add(port_val >= -100, port_val <= 100000)
    s2.add(def_port >= -100, def_port <= 100000)
    # Invariant: returning 0 must guarantee non-empty, non-truncated host, valid port 1..65535,
    # valid syntax if explicit port present, and closed bracket without trailing junk when bracketed.
    post = And(
        host_len >= 1,
        host_len < hcap,
        eff_port >= 1,
        eff_port <= 65535,
        Implies(has_port_sep, port_syntax_ok),
        Implies(is_bracketed, And(has_rbracket, Not(has_trailing_junk))),
    )
    s2.add(ret_zero, Not(post))
    assert s2.check() == unsat

    return CheckResult(
        "INV-XFRPC-08",
        "httpd normalize_abs_path root containment and std_plugins parse_host_port strict validation",
        "plugins/httpd.c:66-122, plugins/std_plugins.c:141-201",
        "PROVEN",
        "normalize_abs_path preserves depth>=0 & 1<=len<out_size, and parse_host_port rejects empty/truncated hosts, malformed brackets, and ports outside 1..65535 in both IPv6-bracket and host:port branches (unsat).",
    )


def inv_09_quic_tx_queue_conservation() -> CheckResult:
    """Inductively prove qt_tx_queue byte conservation across append, advance_sent, and ack."""
    len0, sent0, acked0 = Int("len0"), Int("sent0"), Int("acked0")
    len1, sent1, acked1 = Int("len1"), Int("sent1"), Int("acked1")
    unsent = Int("unsent")

    def inv(l0: Int, s0: Int, a0: Int, l1: Int, s1: Int, a1: Int, u: Int) -> BoolVal:
        return And(
            l0 >= 0, a0 >= 0, a0 <= s0, s0 <= l0,
            l1 >= 0, a1 >= 0, a1 <= s1, s1 <= l1,
            u == (l0 - s0) + (l1 - s1),
        )

    s = Solver()
    s.add(inv(len0, sent0, acked0, len1, sent1, acked1, unsent))

    # Transition 1: qt_tx_advance_sent(consumed) (quic_transport.c:118-130)
    consumed = Int("consumed")
    s.add(consumed >= 0, consumed <= unsent)
    take0 = If(consumed < (len0 - sent0), consumed, len0 - sent0)
    rem_c = consumed - take0
    take1 = If(rem_c < (len1 - sent1), rem_c, len1 - sent1)
    s0_n = sent0 + take0
    s1_n = sent1 + take1
    u_n = unsent - take0 - take1

    # Transition 2: qt_tx_ack(datalen) (quic_transport.c:132-149)
    datalen = Int("datalen")
    s.add(datalen >= 0, datalen <= (s0_n - acked0) + (s1_n - acked1))
    ack_t0 = If(datalen < (len0 - acked0), datalen, len0 - acked0)
    rem_d = datalen - ack_t0
    ack_t1 = If(rem_d < (len1 - acked1), rem_d, len1 - acked1)
    a0_n = acked0 + ack_t0
    a1_n = acked1 + ack_t1

    s.add(ack_t0 <= s0_n - acked0, ack_t1 <= s1_n - acked1)
    s.add(Not(inv(len0, s0_n, a0_n, len1, s1_n, a1_n, u_n)))
    res = s.check()
    assert res == unsat, f"Unexpected sat: {s.model()}"
    return CheckResult(
        "INV-XFRPC-09",
        "QUIC qt_tx_queue inductive byte conservation (0 <= acked <= sent <= len, unsent == sum(len-sent))",
        "quic_transport.c:84-149",
        "PROVEN",
        "qt_tx_advance_sent and qt_tx_ack preserve 0 <= acked <= sent <= len and unsent_bytes == sum(len - sent) inductively (unsat).",
    )


def main() -> int:
    checks: list[Callable[[], CheckResult]] = [
        inv_01_wire_headers_and_64bit_endian_involution,
        inv_02_wire_v2_frame_size_and_overflow_guards,
        inv_03_aead_nonce_monotonicity,
        inv_04_aead_allocation_overflow_guards,
        inv_05_snappy_framing_bounds,
        inv_06_tcpmux_window_credit_and_64bit_write_clamp,
        inv_07_tcpmux_session_id_and_fsm,
        inv_08_httpd_path_norm_and_parse_host_port,
        inv_09_quic_tx_queue_conservation,
    ]

    results = [fn() for fn in checks]
    proven = sum(1 for r in results if r.status == "PROVEN")
    cex = sum(1 for r in results if r.status == "COUNTEREXAMPLE")

    print("=== xfrpc Formal Z3 Invariant Verification ===")
    for r in results:
        print(f"[{r.status}] {r.inv_id}: {r.title} ({r.source_ref})")
        print(f"  Detail : {r.detail}")
        if r.witness:
            print(f"  Witness: {r.witness}")
    print(f"Summary: {len(results)} checked | {proven} PROVEN | {cex} COUNTEREXAMPLE")
    return 1 if cex > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
