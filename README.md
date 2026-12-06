# sstp-client

SSTP VPN client kecil, satu binary, tanpa `pppd` dan tanpa kernel PPP.
Semua PPP (LCP, PAP/MS-CHAPv2, IPCP) dikerjakan di userspace, lalu IP hasil
negosiasi dipasang ke interface `ppp0` lewat `/dev/net/tun`.

```
sstp-client -h <ip/domain[:port]> -u <user> -p <password> [-k] [--default-route]
```

## Build (dari x86_64 ke openstick aarch64)

```bash
rustup target add aarch64-unknown-linux-musl
pip install ziglang            # atau pasang zig dari ziglang.org, di arch paru zig
cargo install cargo-zigbuild

cargo zigbuild --release --target aarch64-unknown-linux-musl
# hasil: target/aarch64-unknown-linux-musl/release/sstp-client  (statis, di-strip)
```

Kirim ke openstick: `scp` atau `adb push`.

## Pakai di openstick

```bash
sudo modprobe tun                       # sekali; atur otomatis: echo tun > /etc/modules-load.d/tun.conf
ls -l /dev/net/tun                      # kalau belum ada: mknod /dev/net/tun c 10 200

# MikroTik (port 81)
sudo ./sstp-client -h 1.2.3.4:81 -u user -p pass -k

# SoftEther (port 34567)
sudo ./sstp-client -h vpn.example.com:34567 -u user -p pass -k
```

Setelah `ppp0 is up`, interface sudah punya IP lokal dan peer dari server.

| Opsi | Fungsi |
|---|---|
| `-h host[:port]` | server (IP atau domain), default port 443 |
| `-P port` | port, alternatif dari `host:port` |
| `-u`, `-p` | user dan password (`SSTP_PASSWORD` juga dibaca, supaya tidak tampak di `ps`) |
| `-k` | jangan verifikasi sertifikat server (self-signed) |
| `--default-route` | semua trafik lewat tunnel (route ke server ditambahkan otomatis lewat gateway lama) |
| `--mtu N` | MTU/MRU tunnel, default 1400 |
| `--ifname NAME` | nama interface, default `ppp0` |
| `--up CMD` / `--down CMD` | jalankan `sh -c CMD` saat link naik/turun; env: `IFNAME LOCAL_IP PEER_IP DNS1 DNS2 MTU` |
| `--no-tun` | hanya negosiasi, tanpa interface (debug) |
| `-v` | log paket PPP/SSTP |

Contoh set DNS dari server:

```bash
sudo ./sstp-client -h 1.2.3.4:81 -u user -p pass -k --default-route \
  --up 'echo "nameserver $DNS1" > /etc/resolv.conf'
```

Ctrl+C / SIGTERM memutus sesi dengan rapi (CALL_DISCONNECT) dan menghapus route server.

## Catatan

- **Waktu sistem**: openstick biasanya tanpa RTC. Tanpa `-k`, verifikasi sertifikat gagal kalau jam salah. Pakai `-k` atau sinkronkan jam dulu.
- **TLS**: rustls, hanya TLS 1.2 dan 1.3. MikroTik SSTP **wajib punya sertifikat** (self-signed boleh). Tanpa sertifikat MikroTik memakai anonymous DH yang tidak didukung rustls.
- **Autentikasi**: MS-CHAPv2 (utama) dengan fallback PAP. Nama `DOMAIN\user` didukung; untuk SoftEther `user@HUB` dikirim apa adanya.
- **Enkripsi PPP (MPPE/CCP)** tidak diimplementasikan (tidak perlu, sudah di dalam TLS). Di profile PPP MikroTik jangan set `use-encryption=required`.
- **Crypto Binding** (SHA256 atau SHA1, mengikuti tawaran server) dikirim di CALL_CONNECTED.
- Hanya IPv4 (IPCP). IPv6CP dan CCP ditolak dengan Protocol-Reject.

## Tes

```bash
cargo test
```

Mencakup vektor tes RFC 2759 dan RFC 3079 serta tata letak paket SSTP dan Compound MAC.
