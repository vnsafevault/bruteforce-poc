#!/usr/bin/env python3
"""
VNSafeVault Brute-Force PoC (Python)
Đọc header dump 512 bytes → brute-force password qua Argon2id + AES-256-GCM

Cài đặt: pip install argon2-cffi pycryptodome

Cách dùng:
  1. Chạy Go tool trước để tạo dump:
     cd src && go run ./cmd/bruteforce
  2. Chạy Python script:
     python3 cmd/bruteforce/bruteforce.py vault_header_dump.bin
"""

import sys
import time
import struct
import hashlib
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, as_completed

try:
    from argon2.low_level import hash_secret_raw, Type
except ImportError:
    print("❌ Cần cài: pip install argon2-cffi")
    sys.exit(1)

try:
    from Crypto.Cipher import AES
except ImportError:
    print("❌ Cần cài: pip install pycryptodome")
    sys.exit(1)


# ═══════════════════════════════════════════════════════
# VNSafeVault V3 Header Layout (512 bytes)
# ═══════════════════════════════════════════════════════
# [0:32]    Salt (bytes 0-7 = magic "SECVLT03")
# [32:44]   Header nonce (12B)
# [44:56]   Password KEK nonce (12B)
# [56:104]  Password-wrapped Master Key (48B = 32 key + 16 GCM tag)
# [104:116] Recovery KEK nonce (12B)
# [116:164] Recovery-wrapped Master Key (48B)
# [164:512] GCM encrypted payload

SALT_OFFSET = 0
SALT_END = 32
PASS_NONCE_OFFSET = 44
PASS_NONCE_END = 56
PASS_WRAPPED_OFFSET = 56
PASS_WRAPPED_END = 104

# Argon2id parameters (phải khớp với Go code)
ARGON2_TIME = 3
ARGON2_MEMORY = 64 * 1024  # 64 MB in KB
ARGON2_THREADS = 4
KEY_SIZE = 32


def derive_key(password: str, salt: bytes, fingerprint: bytes = None) -> bytes:
    """Derive AES-256 key từ password + salt bằng Argon2id."""
    effective_salt = salt
    if fingerprint:
        h = hashlib.sha256()
        h.update(salt)
        h.update(fingerprint)
        effective_salt = h.digest()

    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=effective_salt,
        time_cost=ARGON2_TIME,
        memory_cost=ARGON2_MEMORY,
        parallelism=ARGON2_THREADS,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


def try_unwrap(kek: bytes, nonce: bytes, wrapped_mk: bytes) -> bool:
    """Thử giải mã Master Key bằng KEK. True = password đúng."""
    try:
        cipher = AES.new(kek, AES.MODE_GCM, nonce=nonce)
        # wrapped_mk = ciphertext (32B) + tag (16B)
        ciphertext = wrapped_mk[:32]
        tag = wrapped_mk[32:48]
        cipher.decrypt_and_verify(ciphertext, tag)
        return True
    except (ValueError, KeyError):
        return False


def try_password(args):
    """Worker function cho multiprocessing."""
    password, salt, nonce, wrapped_mk = args
    kek = derive_key(password, salt)
    return password, try_unwrap(kek, nonce, wrapped_mk)


def parse_header(dump: bytes):
    """Parse V3 header dump."""
    if len(dump) != 512:
        raise ValueError(f"Header phải 512 bytes, nhận {len(dump)}")

    magic = dump[0:8]
    if magic != b"SECVLT03":
        raise ValueError(f"Magic sai: {magic!r}, expected b'SECVLT03'")

    return {
        "salt": dump[SALT_OFFSET:SALT_END],
        "pass_nonce": dump[PASS_NONCE_OFFSET:PASS_NONCE_END],
        "pass_wrapped_mk": dump[PASS_WRAPPED_OFFSET:PASS_WRAPPED_END],
    }


def main():
    print("═" * 60)
    print("  VNSafeVault Brute-Force PoC (Python)")
    print("  Mã hóa cấp độ quân sự — kiểm thử bảo mật")
    print("═" * 60)
    print()

    # ─── Đọc dump file ───
    dump_path = sys.argv[1] if len(sys.argv) > 1 else "vault_header_dump.bin"
    if not Path(dump_path).exists():
        print(f"❌ Không tìm thấy: {dump_path}")
        print("   Chạy Go tool trước: go run ./cmd/bruteforce")
        sys.exit(1)

    dump = Path(dump_path).read_bytes()
    header = parse_header(dump)

    print(f"[1/3] Đọc header dump: {dump_path} ({len(dump)} bytes)")
    print(f"  Salt:       {header['salt'].hex()}")
    print(f"  Pass nonce: {header['pass_nonce'].hex()}")
    print(f"  Wrapped MK: {header['pass_wrapped_mk'].hex()}")
    print()

    # ─── Wordlist ───
    wordlist = [
        # Passwords yếu
        "123456",
        "password",
        "admin",
        "tunp",
        "tunp190197",
        "tunp@190197!",
        "Tunp@190197",
        # Passwords gần đúng
        "tunp@19011997",
        "tunp190197#",
        "TUNP@190197",
        # Password đúng
        "tunp@190197",
        # Không bao giờ đến
        "ShouldNotReachHere",
    ]

    print(f"[2/3] BRUTE-FORCE (sequential)")
    print(f"  Wordlist: {len(wordlist)} passwords")
    print(f"  Argon2id: {ARGON2_MEMORY}KB RAM, {ARGON2_TIME} iter, {ARGON2_THREADS} threads")
    print(f"  {'─' * 55}")

    salt = header["salt"]
    nonce = header["pass_nonce"]
    wrapped = header["pass_wrapped_mk"]

    total_tried = 0
    found = False
    found_password = ""
    start = time.time()

    for i, candidate in enumerate(wordlist, 1):
        t0 = time.time()
        kek = derive_key(candidate, salt)
        ok = try_unwrap(kek, nonce, wrapped)
        elapsed = time.time() - t0
        total_tried += 1

        if ok:
            print(f"  ✅ #{i} [{elapsed*1000:.0f}ms] {candidate:20s} → CRACKED! 🔓")
            found = True
            found_password = candidate
            break
        else:
            print(f"  ❌ #{i} [{elapsed*1000:.0f}ms] {candidate:20s} → sai")

    total_time = time.time() - start
    avg_per_try = total_time / total_tried
    tries_per_sec = 1.0 / avg_per_try

    print()
    print(f"[3/3] KẾT QUẢ")
    print(f"  {'─' * 55}")
    print(f"  Tổng thử:    {total_tried} passwords")
    print(f"  Thời gian:   {total_time:.3f}s")
    print(f"  TB/password: {avg_per_try*1000:.0f}ms")
    print(f"  Tốc độ:      {tries_per_sec:.2f} tries/sec")

    if found:
        print(f"\n  🔓 PASSWORD: {found_password}")
    else:
        print(f"\n  🔒 Không tìm thấy")

    # ─── Ước tính thực tế ───
    print()
    print(f"  {'═' * 55}")
    print(f"  📊 ƯỚC TÍNH BRUTE-FORCE")
    print(f"  {'═' * 55}")
    print(f"  Tốc độ: {tries_per_sec:.2f} tries/sec (Python, máy này)")
    print()

    scenarios = [
        ("4 số (PIN)", 1e4),
        ("6 chữ thường", 3.08e8),
        ("8 mixed (a-z,A-Z,0-9,!@#)", 6.1e15),
        ("10 mixed", 3.7e19),
        ("12 mixed", 2.3e23),
        ("Nokia@1280# (wordlist 100K)", 1e5),
    ]

    for name, space in scenarios:
        secs = space / tries_per_sec / 2
        print(f"  {name:35s} {space:>15.0f} → {human_time(secs)}")

    print()
    print(f"  {'═' * 55}")
    print(f"  SO SÁNH Python vs Go")
    print(f"  {'═' * 55}")
    print(f"  Python: {tries_per_sec:.2f} tries/sec")
    print(f"  Go:     ~25 tries/sec (benchmark trước đó)")
    print(f"  Ratio:  Go nhanh hơn ~{25/tries_per_sec:.1f}x")
    print(f"  → Attacker dùng Go/C sẽ nhanh hơn nhiều")
    print()


def human_time(seconds):
    if seconds < 1:
        return f"{seconds*1000:.0f}ms"
    if seconds < 60:
        return f"{seconds:.1f} giây"
    if seconds < 3600:
        return f"{seconds/60:.1f} phút"
    if seconds < 86400:
        return f"{seconds/3600:.1f} giờ"
    if seconds < 86400 * 365:
        return f"{seconds/86400:.1f} ngày"
    years = seconds / (86400 * 365)
    if years < 1000:
        return f"{years:.0f} năm"
    if years < 1e6:
        return f"{years/1000:.0f}K năm"
    if years < 1e9:
        return f"{years/1e6:.0f}M năm"
    return f"{years/1e9:.0f}B năm"


if __name__ == "__main__":
    main()
