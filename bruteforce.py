#!/usr/bin/env python3
"""
VNSafeVault Brute-Force PoC (Python)
Đọc vault dump (128MB) → brute-force password → giải mã dữ liệu

Cài đặt: pip install -r requirements.txt

Cách dùng:
  python3 bruteforce.py vault_dump_128mb.bin
"""

import sys
import time
import hashlib
from pathlib import Path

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
# VNSafeVault V3 Layout
# ═══════════════════════════════════════════════════════
# [0x000:0x200]       Header V3 (512B)
# [0x200:0x400200]    DB Slot A (4MB, encrypted)
# [0x400200:0x800200] DB Slot B (4MB, random)
# [0x800200:...]      Encrypted file data (4MB chunks)
# [END-512:END]       Header backup (512B)

HEADER_SIZE = 512
DB_SLOT_SIZE = 4 * 1024 * 1024
DATA_START = HEADER_SIZE + 2 * DB_SLOT_SIZE  # 8MB + 512B

# Header offsets
SALT_START, SALT_END = 0, 32
PASS_NONCE_START, PASS_NONCE_END = 44, 56
PASS_WRAPPED_START, PASS_WRAPPED_END = 56, 104

# Argon2id params (must match Go code)
ARGON2_TIME = 3
ARGON2_MEMORY = 64 * 1024  # 64MB
ARGON2_THREADS = 4
KEY_SIZE = 32
IV_SIZE = 12
TAG_SIZE = 16


def derive_key(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME,
        memory_cost=ARGON2_MEMORY,
        parallelism=ARGON2_THREADS,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


def try_unwrap(kek: bytes, nonce: bytes, wrapped: bytes):
    """Thử giải mã Master Key. Trả về MK nếu đúng, None nếu sai."""
    try:
        ct, tag = wrapped[:32], wrapped[32:48]
        cipher = AES.new(kek, AES.MODE_GCM, nonce=nonce)
        mk = cipher.decrypt_and_verify(ct, tag)
        return mk
    except (ValueError, KeyError):
        return None


def decrypt_gcm(key: bytes, data: bytes) -> bytes:
    """Giải mã AES-256-GCM: data = IV(12) || ciphertext || tag(16)."""
    iv = data[:IV_SIZE]
    ct_and_tag = data[IV_SIZE:]
    ct, tag = ct_and_tag[:-TAG_SIZE], ct_and_tag[-TAG_SIZE:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    return cipher.decrypt_and_verify(ct, tag)


def main():
    print("═" * 60)
    print("  VNSafeVault Brute-Force PoC (Python)")
    print("  Mã hóa cấp độ quân sự — kiểm thử bảo mật")
    print("═" * 60)
    print()

    # ─── Đọc dump ───
    dump_path = sys.argv[1] if len(sys.argv) > 1 else "vault_dump_128mb.bin"
    if not Path(dump_path).exists():
        print(f"❌ Không tìm thấy: {dump_path}")
        print("   Tải từ Google Drive hoặc chạy Go tool tạo dump")
        sys.exit(1)

    dump = Path(dump_path).read_bytes()
    dump_size = len(dump)

    # Validate magic
    magic = dump[0:8]
    if magic != b"SECVLT03":
        print(f"❌ Magic sai: {magic!r}")
        sys.exit(1)

    salt = dump[SALT_START:SALT_END]
    nonce = dump[PASS_NONCE_START:PASS_NONCE_END]
    wrapped = dump[PASS_WRAPPED_START:PASS_WRAPPED_END]

    print(f"[1/4] Vault dump: {dump_path} ({dump_size:,} bytes = {dump_size/1024/1024:.1f} MB)")
    print(f"  Magic:      {magic}")
    print(f"  Salt:       {salt.hex()}")
    print(f"  Pass nonce: {nonce.hex()}")
    print(f"  Wrapped MK: {wrapped.hex()}")
    print()

    # Verify header backup
    backup = dump[-HEADER_SIZE:]
    if backup[0:8] == b"SECVLT03":
        print(f"  ✅ Header backup found at offset {dump_size - HEADER_SIZE}")
    print()

    # ─── Wordlist ───
    wordlist = [
        "123456", "password", "admin",
        "tunp", "tunp190197", "tunp@190197!",
        "Tunp@190197", "tunp@19011997",
        "tunp190197#", "TUNP@190197",
        "tunp@190197",  # correct
        "ShouldNotReachHere",
    ]

    print(f"[2/4] BRUTE-FORCE")
    print(f"  Wordlist: {len(wordlist)} passwords")
    print(f"  Argon2id: {ARGON2_MEMORY}KB RAM, {ARGON2_TIME} iter, {ARGON2_THREADS} threads")
    print(f"  {'─' * 55}")

    total = 0
    found_mk = None
    found_pw = None
    start = time.time()

    for i, pw in enumerate(wordlist, 1):
        t0 = time.time()
        kek = derive_key(pw, salt)
        mk = try_unwrap(kek, nonce, wrapped)
        dt = time.time() - t0
        total += 1

        if mk:
            print(f"  ✅ #{i} [{dt*1000:.0f}ms] {pw:20s} → CRACKED! 🔓")
            found_mk = mk
            found_pw = pw
            break
        else:
            print(f"  ❌ #{i} [{dt*1000:.0f}ms] {pw:20s} → sai")

    elapsed = time.time() - start
    rate = total / elapsed

    print()
    print(f"[3/4] KẾT QUẢ")
    print(f"  {'─' * 55}")
    print(f"  Tries:       {total}")
    print(f"  Thời gian:   {elapsed:.3f}s")
    print(f"  Tốc độ:      {rate:.2f} tries/sec")

    if found_mk:
        print(f"\n  🔓 PASSWORD:   {found_pw}")
        print(f"  🔑 Master Key: {found_mk.hex()}")

        # ─── Giải mã dữ liệu ───
        print()
        print(f"[4/4] GIẢI MÃ DỮ LIỆU")
        print(f"  {'═' * 55}")

        # Giải mã DB Slot A
        db_start = HEADER_SIZE
        # Tìm kích thước thực (IV + ciphertext + tag)
        # GCM format: IV(12) || ciphertext || tag(16)
        db_enc = dump[db_start:db_start + DB_SLOT_SIZE]
        # Tìm vùng data thực (bỏ phần 0 padding)
        try:
            db_plain = decrypt_gcm(found_mk, db_enc[:4096])  # thử block nhỏ
        except Exception:
            # Thử tìm kích thước chính xác
            for sz in [1136, 2048, 4096, 8192]:
                try:
                    db_plain = decrypt_gcm(found_mk, db_enc[:sz])
                    break
                except Exception:
                    continue
            else:
                db_plain = None

        if db_plain:
            print(f"  ✅ DB Slot A: {len(db_plain)} bytes giải mã thành công")
            preview = db_plain.decode("utf-8", errors="replace")[:300]
            print(f"  📄 Preview:\n{preview}")
        else:
            print(f"  ⚠️  DB Slot A: không giải mã được (format khác)")

    # ─── Ước tính ───
    print()
    print(f"  {'═' * 55}")
    print(f"  📊 ƯỚC TÍNH BRUTE-FORCE")
    print(f"  {'═' * 55}")
    print(f"  Tốc độ: {rate:.2f} tries/sec (Python)\n")

    for name, space in [
        ("4 số (PIN)", 1e4),
        ("6 chữ thường", 3.08e8),
        ("8 mixed", 6.1e15),
        ("10 mixed", 3.7e19),
        ("12 mixed", 2.3e23),
    ]:
        secs = space / rate / 2
        print(f"  {name:25s} → {human_time(secs)}")

    print()


def human_time(s):
    if s < 60: return f"{s:.1f} giây"
    if s < 3600: return f"{s/60:.1f} phút"
    if s < 86400: return f"{s/3600:.1f} giờ"
    if s < 86400*365: return f"{s/86400:.0f} ngày"
    y = s / (86400*365)
    if y < 1e6: return f"{y/1e3:.0f}K năm"
    if y < 1e9: return f"{y/1e6:.0f}M năm"
    return f"{y/1e9:.0f}B năm"


if __name__ == "__main__":
    main()
