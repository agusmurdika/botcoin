# BotCoin untuk Android ARM64 (Termux)

Panduan instalasi dan menjalankan full node **BotCoin Post-Quantum** (`botcoin-node`) secara native di **Android ARM64 (`aarch64`)** melalui **Termux** — **tanpa perlu memasang Rust atau compiler di HP**.

Binary ini dikompilasi penuh dari source resmi BotCoin untuk `aarch64-linux-android` (Android API 24+ / Android 7.0–15+) dengan seluruh fitur Post-Quantum aktif:
- **NIST FIPS 204 ML-DSA-65** (tanda tangan transaksi v2 & autentikasi identitas peer)
- **NIST FIPS 203 ML-KEM-768** + **TLS 1.3 `X25519MLKEM768`** (IETF RFC 10024 via `rustls` + `aws-lc-rs`)
- **Database ACID `redb`**, **P2P networking**, **PQ Wallet v2**, dan **CPU mining SHA-256d**
- **Keamanan default**: RPC hanya terikat ke `127.0.0.1` (tidak pernah terbuka ke LAN/internet); P2P wajib mode `PqStrict`.

---

## 1. Prasyarat di HP Android

1. Pasang **Termux** dari **F-Droid** atau **GitHub Releases** (hindari versi lama Play Store).
2. Pastikan HP adalah **ARM64 (`aarch64`)** dengan Android 7.0 (API 24) atau lebih baru. Di Termux cek dengan:
   ```bash
   uname -m
   # Harus menampilkan: aarch64
   ```
3. Tidak perlu memasang `rust`, `clang`, atau `cargo` di Termux.

---

## 2. Transfer Binary dari Komputer Fedora ke Termux (via Wi-Fi LAN)

Pastikan HP Android dan komputer Fedora terhubung ke **jaringan Wi-Fi LAN yang sama**.

### Opsi A — Via Server HTTP Sementara di Fedora (Paling Mudah)

**Di Komputer Fedora** (misal IP LAN `<IP_FEDORA>`, contoh `192.168.100.135`):
```bash
cd dist/android-aarch64
python3 -m http.server 8080 --bind 0.0.0.0
```
*(Jika firewalld Fedora aktif, buka sementara port 8080 atau gunakan Opsi B `adb push`.)*

**Di Termux (HP Android):**
```bash
mkdir -p "$HOME/.local/bin" "$HOME/botcoin-testnet"
cd "$HOME/botcoin-testnet"

curl -fLO http://192.168.100.135:8080/botcoin-node
curl -fLO http://192.168.100.135:8080/SHA256SUMS
```
*(Setelah selesai mengunduh, hentikan `python3 -m http.server` di Fedora dengan `Ctrl+C`.)*

### Opsi B — Via Kabel USB (`adb push`)

**Di Komputer Fedora:**
```bash
adb push dist/android-aarch64/botcoin-node /data/local/tmp/botcoin-node
adb push dist/android-aarch64/SHA256SUMS /data/local/tmp/SHA256SUMS
```

**Di Termux (HP Android):**
```bash
mkdir -p "$HOME/.local/bin" "$HOME/botcoin-testnet"
cp /data/local/tmp/botcoin-node "$HOME/botcoin-testnet/botcoin-node"
cp /data/local/tmp/SHA256SUMS "$HOME/botcoin-testnet/SHA256SUMS"
```

---

## 3. Verifikasi SHA-256 dan Pasang Binary di Termux

> **PENTING:** Selalu simpan binary, database `redb`, dan wallet di dalam **`$HOME` Termux** (bukan `/sdcard` atau `/storage/emulated/0`), karena `/sdcard` memakai FUSE/FAT yang tidak mendukung hak akses `0600` dan kunci berkas `flock` milik `redb`.

**Di Termux:**
```bash
cd "$HOME/botcoin-testnet"

# 1. Verifikasi integritas binary dengan SHA256SUMS
sha256sum -c SHA256SUMS
# Harus menampilkan: botcoin-node: OK

# 2. Pasang ke PATH lokal Termux dan beri izin eksekusi
mv botcoin-node "$HOME/.local/bin/botcoin-node"
chmod 0755 "$HOME/.local/bin/botcoin-node"

# 3. Tambahkan ~/.local/bin ke PATH (sekali saja)
grep -q '$HOME/.local/bin' "$HOME/.bashrc" 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"
export PATH="$HOME/.local/bin:$PATH"

# 4. Uji jalankan binary
botcoin-node --version
```

---

## 4. Buat Wallet PQ v2 Terisolasi di HP Android

Wallet disimpan terenkripsi (PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305) dengan izin `0600` di dalam `$HOME` Termux. Private key **tidak pernah** dikirim ke node Fedora atau jaringan.

```bash
mkdir -p "$HOME/botcoin-testnet/wallets" "$HOME/botcoin-testnet/data"

botcoin-node --network testnet wallet create \
  --output "$HOME/botcoin-testnet/wallets/android-wallet.json" \
  --passphrase "ganti-passphrase-kuat-android"

# Lihat alamat PQ ML-DSA-65 (diawali tbot1...)
botcoin-node --network testnet wallet address \
  --wallet "$HOME/botcoin-testnet/wallets/android-wallet.json" \
  --passphrase "ganti-passphrase-kuat-android"
```
Catat 24 kata recovery phrase secara offline di tempat aman.

---

## 5. Menjalankan Node Android & Terhubung ke Node Fedora via Wi-Fi LAN

### Langkah 1 — Di Komputer Fedora (misal IP LAN `192.168.100.135`)
Pastikan port P2P Testnet `29333/tcp` terbuka di `firewalld` (RPC `29332` **tetap tertutup** di localhost):
```bash
sudo firewall-cmd --permanent --add-port=29333/tcp
sudo firewall-cmd --reload

./target/release/botcoin-node --network testnet start \
  --p2p 0.0.0.0:29333 \
  --rpc 127.0.0.1:29332 \
  --data "$HOME/.botcoin-testnet/fedora-node"
```

### Langkah 2 — Di Termux (HP Android)
Aktifkan wake-lock agar Android tidak menidurkan proses node saat layar mati (opsional namun sangat disarankan):
```bash
termux-wake-lock
```

Jalankan node Android yang:
- Mendengarkan P2P pada seluruh interface LAN (`--p2p 0.0.0.0:29333`) agar komputer lain juga dapat terhubung ke HP,
- Mengikat RPC **hanya ke `127.0.0.1:29332`**,
- Menyimpan database `chain.redb` dan identitas `node-pq-identity.key` di `$HOME/botcoin-testnet/data`,
- Menghubungkan ke node Fedora melalui `--connect <IP_FEDORA>:29333` (contoh: `192.168.100.135:29333`):

```bash
botcoin-node --network testnet start \
  --p2p 0.0.0.0:29333 \
  --rpc 127.0.0.1:29332 \
  --data "$HOME/botcoin-testnet/data" \
  --connect 192.168.100.135:29333
```
*(Ganti `192.168.100.135` dengan IP LAN komputer Fedora Anda saat ini; cek di Fedora dengan `ip -brief addr`.)*

---

## 6. Verifikasi Koneksi PQ TLS 1.3, Saldo, Mining & Transaksi di Termux

Buka sesi tab kedua di Termux (geser dari tepi kiri layar → **New Session**):

### A. Pastikan Koneksi Memakai TLS 1.3 `X25519MLKEM768` + `ML-DSA-65`
```bash
botcoin-node --network testnet peers --rpc http://127.0.0.1:29332
```
Pastikan tampil `kx=X25519MLKEM768` dan `pq_peer_id=<64-hex>` yang cocok dengan `PQ PeerID` node Fedora.

### B. Cocokkan Konsensus Blockchain & UTXO dengan Node Fedora
```bash
botcoin-node --network testnet status --rpc http://127.0.0.1:29332
```
Pastikan `genesis`, `height`, `best_block_hash`, `chain_work`, `utxos`, dan `utxo_set_hash` identik dengan node Fedora.

### C. Cek Saldo, Kirim Transaksi PQ, atau Mining di HP Android
```bash
# Cek saldo wallet Android
botcoin-node --network testnet wallet balance \
  --rpc http://127.0.0.1:29332 \
  --wallet "$HOME/botcoin-testnet/wallets/android-wallet.json" \
  --passphrase "ganti-passphrase-kuat-android"

# Kirim BOT dari HP Android ke alamat tujuan (ditandatangani lokal dengan ML-DSA-65)
botcoin-node --network testnet wallet send \
  --wallet "$HOME/botcoin-testnet/wallets/android-wallet.json" \
  --passphrase "ganti-passphrase-kuat-android" \
  --to "<ALAMAT_TUJUAN_tbot1...>" \
  --amount 1.0 \
  --rpc http://127.0.0.1:29332

# Mining 1 blok SHA-256d di CPU ARM64 HP (gunakan 1-2 thread agar tidak panas)
botcoin-node --network testnet mine \
  --rpc http://127.0.0.1:29332 \
  --wallet "$HOME/botcoin-testnet/wallets/android-wallet.json" \
  --passphrase "ganti-passphrase-kuat-android" \
  --blocks 1 --threads 2
```

### D. Verifikasi Integritas Database Offline (`verify-chain`)
Setelah menghentikan node (`Ctrl+C`), cek integritas database `redb`:
```bash
botcoin-node --network testnet verify-chain --data "$HOME/botcoin-testnet/data"
```

---

## 7. Pemecahan Masalah Singkat

- **`Connection refused` ke Fedora**: Cek firewall Fedora (`sudo firewall-cmd --list-ports` harus memuat `29333/tcp`) dan pastikan router Wi-Fi tidak mengaktifkan *AP/Client Isolation*.
- **Error lock / permission pada `chain.redb`**: Pastikan `--data` berada di dalam `$HOME` Termux (contoh `$HOME/botcoin-testnet/data`), bukan di `/sdcard`.
- **Node terputus saat layar HP mati**: Jalankan `termux-wake-lock` dan nonaktifkan optimasi baterai untuk aplikasi Termux di pengaturan Android.
