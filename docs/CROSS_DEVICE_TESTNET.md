# BotCoin Cross-Device Testnet Guide (LAN & WAN)

Panduan lengkap untuk membangun, memasang, menjalankan, dan menguji **BotCoin Post-Quantum Testnet** pada **minimal 3 komputer fisik berbeda** melalui **LAN** maupun **WAN (internet)** — tanpa server pusat, dengan enkripsi wajib **TLS 1.3 `X25519MLKEM768` (RFC 10024)** dan autentikasi identitas mutual **NIST FIPS 204 `ML-DSA-65`**.

> **Aturan Keamanan Wajib:**
> 1. **Database terisolasi**: Setiap komputer wajib menggunakan `--data` (`chain.redb` dan `node-pq-identity.key`) sendiri. Jangan pernah berbagi direktori data antar node.
> 2. **Wallet terisolasi**: Setiap komputer membuat dan menyimpan file wallet terenkripsi sendiri (`chmod 0600`). Private key tidak pernah dikirim ke node lain atau lewat jaringan.
> 3. **RPC hanya localhost**: Biarkan `--rpc 127.0.0.1:29332` (default). **Jangan** pernah menggunakan `--allow-unsafe-public-rpc` pada jaringan LAN atau internet.
> 4. **Mode PQ ketat**: Jangan pernah menyertakan `--allow-insecure-plaintext-p2p`. Default node selalu `PqStrict` (`X25519MLKEM768` + `ML-DSA-65`).

---

## 1. Instalasi di Fedora dan Linux Lainnya

### Fedora 40–44 / RHEL / Rocky Linux
```bash
sudo dnf install -y git gcc gcc-c++ cmake perl make pkgconf-pkg-config
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

### Ubuntu / Debian
```bash
sudo apt update && sudo apt install -y git build-essential cmake perl pkg-config curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

### Arch Linux
```bash
sudo pacman -S --needed git base-devel cmake perl pkgconf rustup
rustup default stable
```

### Build Binary Release (Jalankan di setiap komputer)
```bash
cd ~/BotCoin/botcoin
cargo build --release --bin botcoin-node
# Opsional: pasang ke PATH lokal
install -Dm755 target/release/botcoin-node ~/.local/bin/botcoin-node
```

---

## 2. Pengaturan Firewall (Hanya Buka Port P2P `29333/tcp`)

> **Penting:** Buka **hanya** port P2P Testnet `29333/tcp`. **Jangan** membuka port RPC `29332/tcp` di firewall!

### Fedora (`firewalld`)
```bash
sudo firewall-cmd --permanent --add-port=29333/tcp
sudo firewall-cmd --reload
sudo firewall-cmd --list-ports
```

### Ubuntu / Debian (`ufw`)
```bash
sudo ufw allow 29333/tcp comment 'BotCoin Testnet PQ P2P'
sudo ufw status
```

Cek IP LAN masing-masing komputer:
```bash
ip -brief addr
```
Misalkan 3 komputer fisik di LAN yang sama memiliki IP:
- **Komputer A (Node A)**: `192.168.100.10`
- **Komputer B (Node B)**: `192.168.100.11`
- **Komputer C (Node C)**: `192.168.100.12`

---

## 3. Pengujian 3 Komputer Fisik di LAN (Tanpa Server Pusat)

Setiap komputer menggunakan `--connect` langsung ke IP LAN peer lain (bootstrap peer-to-peer murni, tanpa server pusat).

### Langkah 1 — Buat Wallet PQ v2 Terisolasi di Setiap Komputer

**Di Komputer A:**
```bash
mkdir -p ~/.botcoin-testnet/wallets
botcoin-node --network testnet wallet create \
  --output ~/.botcoin-testnet/wallets/wallet-a.json \
  --passphrase "ganti-passphrase-kuat-A"
ADDR_A=$(botcoin-node --network testnet wallet address \
  --wallet ~/.botcoin-testnet/wallets/wallet-a.json \
  --passphrase "ganti-passphrase-kuat-A")
echo "ADDR_A=$ADDR_A"
```

**Di Komputer B:**
```bash
mkdir -p ~/.botcoin-testnet/wallets
botcoin-node --network testnet wallet create \
  --output ~/.botcoin-testnet/wallets/wallet-b.json \
  --passphrase "ganti-passphrase-kuat-B"
ADDR_B=$(botcoin-node --network testnet wallet address \
  --wallet ~/.botcoin-testnet/wallets/wallet-b.json \
  --passphrase "ganti-passphrase-kuat-B")
echo "ADDR_B=$ADDR_B"
```

**Di Komputer C:**
```bash
mkdir -p ~/.botcoin-testnet/wallets
botcoin-node --network testnet wallet create \
  --output ~/.botcoin-testnet/wallets/wallet-c.json \
  --passphrase "ganti-passphrase-kuat-C"
ADDR_C=$(botcoin-node --network testnet wallet address \
  --wallet ~/.botcoin-testnet/wallets/wallet-c.json \
  --passphrase "ganti-passphrase-kuat-C")
echo "ADDR_C=$ADDR_C"
```

Pastikan semua alamat diawali `tbot1` (Bech32m v2 ML-DSA-65, 256-bit commitment) dan file wallet memiliki izin `0600`.

### Langkah 2 — Jalankan Ketiga Node di Interface LAN (`0.0.0.0:29333`) + RPC Localhost (`127.0.0.1:29332`)

**Di Komputer A (`192.168.100.10`):**
```bash
botcoin-node --network testnet start \
  --p2p 0.0.0.0:29333 \
  --rpc 127.0.0.1:29332 \
  --data ~/.botcoin-testnet/node-a
```

**Di Komputer B (`192.168.100.11`):**
```bash
botcoin-node --network testnet start \
  --p2p 0.0.0.0:29333 \
  --rpc 127.0.0.1:29332 \
  --data ~/.botcoin-testnet/node-b \
  --connect 192.168.100.10:29333
```

**Di Komputer C (`192.168.100.12`):**
```bash
botcoin-node --network testnet start \
  --p2p 0.0.0.0:29333 \
  --rpc 127.0.0.1:29332 \
  --data ~/.botcoin-testnet/node-c \
  --connect 192.168.100.10:29333 \
  --connect 192.168.100.11:29333
```

### Langkah 3 — Verifikasi Enkripsi PQ TLS 1.3 & Autentikasi ML-DSA-65 di Ketiga Komputer
Di terminal kedua masing-masing komputer:
```bash
botcoin-node --network testnet peers --rpc http://127.0.0.1:29332
```
Pastikan setiap peer menampilkan:
- `kx=X25519MLKEM768`
- `pq_peer_id=<64-hex>` yang cocok dengan `PQ PeerID` milik komputer tujuan (bisa dicocokkan langsung antar layar untuk verifikasi anti-MITM out-of-band).

### Langkah 4 — Mining di Node A, Kirim Transaksi A → B, Konfirmasi & Verifikasi Node C
**Di Komputer A** (mine 11 blok agar coinbase blok 1 matang; `coinbase_maturity` testnet = 10):
```bash
botcoin-node --network testnet mine \
  --rpc http://127.0.0.1:29332 \
  --wallet ~/.botcoin-testnet/wallets/wallet-a.json \
  --passphrase "ganti-passphrase-kuat-A" \
  --blocks 11 --threads 2
```

Kirim `10.0 BOT` dari Node A ke alamat `$ADDR_B` (ditandatangani lokal dengan ML-DSA-65):
```bash
botcoin-node --network testnet wallet send \
  --wallet ~/.botcoin-testnet/wallets/wallet-a.json \
  --passphrase "ganti-passphrase-kuat-A" \
  --to "<ISI_ADDR_B>" \
  --amount 10.0 \
  --rpc http://127.0.0.1:29332
```

**Di Komputer C** — pastikan transaksi masuk mempool Node C sebelum ditambang:
```bash
botcoin-node --network testnet status --rpc http://127.0.0.1:29332
# Periksa: mempool_txs : 1
```

**Di Komputer A** — konfirmasi transaksi dengan menambang 1 blok:
```bash
botcoin-node --network testnet mine \
  --rpc http://127.0.0.1:29332 \
  --wallet ~/.botcoin-testnet/wallets/wallet-a.json \
  --passphrase "ganti-passphrase-kuat-A" \
  --blocks 1 --threads 2
```

**Di Komputer B & C** — cek saldo B (`10.00000000 BOT`) dan tinggi blok `12`:
```bash
botcoin-node --network testnet wallet balance \
  --rpc http://127.0.0.1:29332 \
  --wallet ~/.botcoin-testnet/wallets/wallet-b.json \
  --passphrase "ganti-passphrase-kuat-B"
```

### Langkah 5 — Uji Putus Koneksi B, Lanjutkan A & C, Sambung Ulang B & Restart DB
1. **Putuskan Komputer B**: hentikan `botcoin-node` di Komputer B (`Ctrl+C`) atau cabut/matikan Wi-Fi/LAN sementara.
2. **Lanjutkan blockchain di Komputer A & C**:
   - Di Komputer A: mine 2 blok (`--blocks 2`).
   - Di Komputer C: mine 2 blok (`--blocks 2`, ke alamat `$ADDR_C`).
   - Pastikan Komputer A dan C sama-sama di `height: 16`.
3. **Sambungkan kembali Komputer B** dengan perintah `start` yang sama (direktori `--data ~/.botcoin-testnet/node-b` yang sama):
   ```bash
   botcoin-node --network testnet start \
     --p2p 0.0.0.0:29333 \
     --rpc 127.0.0.1:29332 \
     --data ~/.botcoin-testnet/node-b \
     --connect 192.168.100.10:29333 \
     --connect 192.168.100.12:29333
   ```
   Node B memuat state dari `chain.redb` (pemulihan database), mempertahankan `PQ PeerID` ML-DSA-65 yang sama, lalu otomatis mengejar blok `13..16` dari A/C.
4. **Verifikasi Konsensus Identik pada A, B, dan C**:
   Jalankan di **ketiga komputer** dan bandingkan nilai keluarannya:
   ```bash
   botcoin-node --network testnet status --rpc http://127.0.0.1:29332
   ```
   Semua 3 komputer **wajib identik** pada:
   - `genesis` (`0009d307565ae465a2bf8fcd4c0c2e0bf6c24cf528418270ce5aa3c4c56cb001`)
   - `height`
   - `best_block_hash`
   - `chain_work`
   - `utxos`
   - `utxo_set_hash` (digest SHA-256d deterministik seluruh UTXO set)
5. **Verifikasi Integritas Database Offline (`verify-chain`)** setelah mematikan node dengan `Ctrl+C`:
   ```bash
   botcoin-node --network testnet verify-chain --data ~/.botcoin-testnet/node-a
   botcoin-node --network testnet verify-chain --data ~/.botcoin-testnet/node-b
   botcoin-node --network testnet verify-chain --data ~/.botcoin-testnet/node-c
   ```

---

## 4. Prosedur Pengujian WAN (Internet & Peer Manual)

Setelah pengujian LAN lulus, lanjutkan ke jaringan internet antar-lokasi/ISP berbeda:

### Prasyarat Jaringan WAN
1. **Minimal satu node memiliki IP publik atau DDNS** (misal melalui port forwarding router TCP `29333` → IP LAN komputer node, atau VPS Linux pribadi milik operator testnet).
   - **Router Port Forwarding**: Forward eksternal `TCP 29333` → `<IP_LAN_NODE>:29333`.
   - **JANGAN** forward port `29332` (RPC). RPC harus selalu tetap `127.0.0.1:29332`.
2. **Firewall Host**: hanya buka `29333/tcp` (`firewall-cmd --permanent --add-port=29333/tcp && firewall-cmd --reload`).
3. **DNS/DDNS didukung penuh**: `--connect` menerima baik `<IP_PUBLIK>:29333`, `[<IPv6>]:29333`, maupun `<hostname-ddns>:29333`.

### Menjalankan Node WAN

**Node WAN Publik (misal IP publik `203.0.113.10` atau DDNS `node-a.example.net`):**
```bash
botcoin-node --network testnet start \
  --p2p 0.0.0.0:29333 \
  --external-addr 203.0.113.10:29333 \
  --rpc 127.0.0.1:29332 \
  --data ~/.botcoin-testnet/wan-node-a
```

**Node WAN di Lokasi B (di balik NAT rumahan/seluler — tidak perlu port forwarding untuk outbound):**
```bash
botcoin-node --network testnet start \
  --p2p 0.0.0.0:29333 \
  --rpc 127.0.0.1:29332 \
  --data ~/.botcoin-testnet/wan-node-b \
  --connect 203.0.113.10:29333
```

**Node WAN di Lokasi C (menghubungi peer manual A dan/atau B):**
```bash
botcoin-node --network testnet start \
  --p2p 0.0.0.0:29333 \
  --rpc 127.0.0.1:29332 \
  --data ~/.botcoin-testnet/wan-node-c \
  --connect node-a.example.net:29333 \
  --connect <IP_ATAU_HOST_B>:29333
```

### Checklist Verifikasi WAN
1. Jalankan `botcoin-node --network testnet peers --rpc http://127.0.0.1:29332` di setiap lokasi:
   - Pastikan `kx=X25519MLKEM768` pada semua peer.
   - Cocokkan `pq_peer_id` secara out-of-band (chat/telepon) antar operator node untuk memastikan tidak ada MITM.
2. Pastikan port RPC tidak terbuka dari luar: dari komputer lain, `nc -zv <IP_PUBLIK> 29332` harus gagal (`Connection refused` / timeout), sedangkan `nc -zv <IP_PUBLIK> 29333` berhasil.
3. Ulangi uji transaksi PQ lintas-lokasi, putus koneksi (disconnect/reconnect), restart database, dan cocokkan `genesis`, `height`, `best_block_hash`, `chain_work`, serta `utxo_set_hash`.

---

## 5. Uji Otomatis End-to-End Menggunakan Interface LAN Lokal

Untuk memverifikasi binary `botcoin-node` nyata secara langsung pada interface LAN aktif mesin ini (tanpa loopback P2P):
```bash
chmod +x scripts/run_lan_3node_e2e_test.sh
./scripts/run_lan_3node_e2e_test.sh
```
Skrip ini secara otomatis mendeteksi IP LAN aktif (misalnya `192.168.100.135` pada `wlp3s0`), menjalankan 3 proses `botcoin-node` terpisah dengan 3 database `redb` & 3 wallet PQ v2 terisolasi, memverifikasi penolakan RPC non-loopback, memverifikasi `X25519MLKEM768` + `ML-DSA-65`, melakukan mining, transaksi A→B, verifikasi C, disconnect B, lanjutan A+C, reconnect/restart recovery B, dan pengecekan `utxo_set_hash` + `verify-chain`.
