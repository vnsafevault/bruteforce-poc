# 🔓 VNSafeVault Brute-Force PoC

Kiểm thử khả năng chống brute-force của [VNSafeVault v3.0](https://github.com/vnsafevault/golang-app).

## Tổng quan

VNSafeVault sử dụng **Argon2id** (64MB, 3 iter) + **AES-256-GCM** để bảo vệ Master Key. Script này:

1. Đọc vault dump 128MB (header + encrypted DB + encrypted files)
2. Brute-force password qua Argon2id → AES-GCM unwrap
3. Giải mã DB + files khi tìm đúng password

## Cấu trúc

```
├── bruteforce.py            # Python brute-force script
├── vault_dump_128mb.bin     # Full vault dump 128MB (Google Drive)
├── requirements.txt
└── README.md
```

## Cài đặt

```bash
pip install -r requirements.txt
```

## Sử dụng

### 1. Tải vault dump

Tải `vault_dump_128mb.bin` (128MB) từ Google Drive:
> **[📥 Download vault_dump_128mb.bin](https://drive.google.com/file/d/1CblfWbRDuZt9Cg7PDCkUeBr7BKTt4ogF/view?usp=sharing)**

### 2. Chạy brute-force

```bash
python3 bruteforce.py vault_dump_128mb.bin
```

## Vault Layout (128MB)

```
[0x000:0x200]       Header V3 (512B) — Salt + Wrapped Master Key
[0x200:0x400200]    DB Slot A (4MB) — Encrypted SQLite (file metadata + audit log)
[0x400200:0x800200] DB Slot B (4MB) — Crash-safe redundancy
[0x800200:...]      Encrypted files — AES-256-GCM 4MB chunks
[END-512:END]       Header backup (512B)
```

## Thuật toán

```python
for password in wordlist:
    kek = Argon2id(password, salt, 64MB, 3iter)   # ~33ms
    mk  = AES-256-GCM.Decrypt(kek, nonce, wrapped_mk)
    if GCM_tag_valid:
        # Đúng! Dùng mk để giải mã toàn bộ vault
        db     = AES-GCM.Decrypt(mk, db_slot_a)
        files  = AES-GCM.Decrypt(mk, file_chunks)
```

## Kết quả benchmark (Apple M1)

| Tốc độ | Python | Go |
|--------|--------|-----|
| tries/sec | ~28 | ~26 |

| Password | Combos | Thời gian |
|----------|--------|-----------|
| 4 số | 10K | 3 phút |
| 6 chữ | 308M | 62 ngày |
| 8 mixed | 6.1×10¹⁵ | 3M năm ✅ |
| 10 mixed | 3.7×10¹⁹ | 20B năm ✅ |

## License

MIT — Educational/research purpose only.
