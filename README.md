# 🔓 VNSafeVault Brute-Force PoC

Kiểm thử khả năng chống brute-force của VNSafeVault v3.0.

## Tổng quan

VNSafeVault sử dụng **Argon2id** (64MB RAM, 3 iterations, 4 threads) + **AES-256-GCM** để bảo vệ Master Key. Script này minh chứng:

1. Attacker dump raw USB → lấy được header 512 bytes
2. Reverse engineer app → biết thuật toán (nhưng không giúp gì — Kerckhoffs's Principle)
3. Brute-force offline → **tốc độ bị giới hạn bởi Argon2id** (~25-30 tries/sec)

## Cấu trúc

```
├── bruteforce.py          # Python brute-force script
├── vault_header_dump.bin  # Header dump 512 bytes (tải từ Google Drive)
├── requirements.txt       # Python dependencies
└── README.md
```

## Cài đặt

```bash
pip install -r requirements.txt
```

## Sử dụng

### 1. Tải header dump

Tải `vault_header_dump.bin` từ Google Drive (link bên dưới) vào thư mục này.

> ⚠️ File dump chứa header mã hóa — **KHÔNG** chứa dữ liệu người dùng.

### 2. Chạy brute-force

```bash
python3 bruteforce.py vault_header_dump.bin
```

### Output mẫu

```
════════════════════════════════════════════════════════════
  VNSafeVault Brute-Force PoC (Python)
════════════════════════════════════════════════════════════

[1/3] Đọc header dump: vault_header_dump.bin (512 bytes)
  Salt:       534543564c543033...
  Pass nonce: 9696640178da020f...
  Wrapped MK: 68b602a8ccddc3bb...

[2/3] BRUTE-FORCE (sequential)
  Wordlist: 12 passwords
  Argon2id: 65536KB RAM, 3 iter, 4 threads
  ❌ #1 [53ms] 123456               → sai
  ❌ #2 [33ms] password             → sai
  ...
  ✅ #11 [33ms] <password>           → CRACKED! 🔓

[3/3] KẾT QUẢ
  Tốc độ: ~28 tries/sec (Python)
  8 mixed chars → 3 triệu năm
  10 mixed chars → 20 tỷ năm
```

## V3 Header Layout (512 bytes)

```
[0:8]     Magic "SECVLT03"
[8:32]    Salt (24 bytes random)
[32:44]   Header nonce (12B)
[44:56]   Password KEK nonce (12B)          ← dùng để unwrap
[56:104]  Password-wrapped Master Key (48B) ← target
[104:116] Recovery KEK nonce (12B)
[116:164] Recovery-wrapped Master Key (48B)
[164:512] GCM encrypted payload
```

## Thuật toán brute-force

```
for password in wordlist:
    1. kek = Argon2id(password, salt, 64MB, 3iter, 4threads) → 32 bytes
    2. master_key = AES-256-GCM.Decrypt(kek, nonce, wrapped_mk)
    3. if GCM tag valid → PASSWORD FOUND
```

## Ước tính thời gian crack

| Password | Combos | 1 CPU (28/s) | 100 GPU (~5K/s) |
|----------|--------|-------------|-----------------|
| 4 số (PIN) | 10K | 3 phút | < 1 giây |
| 6 chữ thường | 308M | 62 ngày | 8 giờ |
| 8 mixed | 6.1×10¹⁵ | 3M năm | 19K năm |
| 10 mixed | 3.7×10¹⁹ | 20B năm | 117M năm |
| 12 mixed | 2.3×10²³ | 127K B năm | ∞ |

## Kết luận

- **Argon2id** làm brute-force cực kỳ chậm (~30 tries/sec vs hàng triệu SHA/PBKDF2)
- **Password ≥ 8 ký tự mixed** → an toàn trước mọi GPU cluster
- **Password ≥ 10 ký tự** → an toàn cấp nation-state
- **Wordlist attack** là mối đe dọa lớn nhất → cần password không có trong dictionary

## License

MIT — Educational/research purpose only.
