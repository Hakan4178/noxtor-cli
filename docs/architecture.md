# noxtor-cli Mimari Dokümanı

> Kapsamlı sistem mimarisi: RX/TX yolları, durum makinesi, kripto katmanı, güvenlik savunma katmanları, test kapsamı.
>
> **Son güncelleme:** 23 Aralık 2026 · `main` (`d0ad2de`): dokümantasyon güncel
> kaynak ve testlerle senkronize edildi; H2/H3, F2/F5, E9 TOFU bağlama ve
> Landlock daraltmaları yansıtılıyor.
> **Not:** Satır referansları yaklaşıktır; güncel konum için sembol adlarını kullanın.

---

## İçindekiler

1. [Genel Bakış](#1-genel-bakış)
2. [Sistem Bileşenleri](#2-sistem-bileşenleri)
3. [RX Yolu (Alma)](#3-rx-yolu-alma)
4. [TX Yolu (Gönderme)](#4-tx-yolu-gönderme)
5. [Durum Makinesi](#5-durum-makinesi)
6. [Kripto Katmanı](#6-kripto-katmanı)
7. [Noise Protokolü](#7-noise-protokolü)
8. [Dosya Transferi](#8-dosya-transferi)
9. [TUI Katmanı](#9-tui-katmanı)
10. [Güvenlik Savunma Katmanları](#10-güvenlik-savunma-katmanları)
11. [Test Kapsamı](#11-test-kapsamı)
12. [Dosya Haritası](#12-dosya-haritası)

---

## 1. Genel Bakış

noxtor-cli, Tor üzerinden anonim mesajlaşma uygulaması. Çoklu peer bağlantısı (`NOX_MAX_PEERS = 16`), Noise XX protokolü ile şifreli kanal, AF_UNIX socket.

```
┌─────────────────────────────────────────────────────────────┐
│                        noxtor-cli                           │
├─────────┬──────────┬──────────┬──────────┬─────────────────┤
│  TUI/   │  State   │  Noise   │  Frame   │    Network      │
│  stdin  │  Machine │  Crypto  │  Codec   │  (AF_UNIX+Tor)  │
├─────────┴──────────┴──────────┴──────────┴─────────────────┤
│                     Crypto Layer                            │
│  PIN → Argon2id → master_key → subkeys → ChaChaPoly-1305  │
├─────────────────────────────────────────────────────────────┤
│                  Security Layers                            │
│  Seccomp (3-stage) │ Landlock LSM │ Arena │ CET-SS          │
│  SO_PEERCRED (Tor control + SOCKS)                         │
└─────────────────────────────────────────────────────────────┘
```

---

## 2. Sistem Bileşenleri

### 2.1 Kaynak Dosyaları (20 adet)

| Dosya | Satır | Görev |
|-------|-------|-------|
| `src/arena.c` | 747 | mmap tabanlı güvenli bellek havuzu; koşulsuz strict mlock + T-05 çift-init guard'ı |
| `src/cet_shstk.c` | 220 | CET-SS shadow stack kilidi + fork-CP self-test (init 4b) |
| `src/crypto.c` | 970 | Argon2id, Ed25519, Curve25519 dönüşümü, onion seed/claim |
| `src/database.c` | 1119 | SQLite: kontakt, mesaj kuyruğu, geçmiş |
| `src/event_loop.c` | 1596 | Ana epoll event loop, frame işleme, H2/H3 |
| `src/file_transfer.c` | 939 | Dosya gönderme/alma (BLAKE2b, 305B METADATA) |
| `src/frame_queue.c` | 162 | C1 sıralı TX frame kuyruğu (nonce/write sırası) |
| `src/landlock_sandbox.c` | 721 | Landlock LSM dosya erişim kontrolü; F1/F3/F5 daraltmaları |
| `src/linenoise.c` | 2370 | linenoise secure fork — satır düzenleme (sodium allocator hook'ları) |
| `src/log.c` | 346 | Modül bazlı loglama (TUI entegre) |
| `src/main.c` | 1635 | Başlatma, PIN, key derivation, args |
| `src/network.c` | 2131 | Tor spawn, SOCKS5, epoll, frame encode/decode, ADD_ONION |
| `src/noise.c` | 1235 | Noise XX protocol implementasyonu |
| `src/seccomp.c` | 692 | 3 aşamalı seccomp-bpf loading (TSYNC zorunlu, fail-closed) |
| `src/state_machine.c` | 547 | Peer durum makinesi (8 durum, 18 olay, 48 geçiş; 10 action) |
| `src/stdin_handler.c` | 1029 | Komut işleme, mesaj segmentasyonu |
| `src/tui.c` | 800 | termbox2 tabanlı TUI (3 panel) |
| `src/frontend.c` | 253 | Ortak frontend katmanı — `ui_print_*` sarmalayıcılar, dispatch (`frontend_emit`), `ui_strip_ansi`, `fe_now_tm` (eski adıyla ui.c) |
| `src/fe_ansi.c` | 538 | Atomic ANSI backend — tema (`ansi_ctx`), çizim, `fe_ansi_ops` |
| `src/fe_tui.c` | 69 | TUI backend — `fe_tui_ops` (termbox2 çizim yolları) |

### 2.2 Header Dosyaları (22 adet)

| Dosya | Görev |
|-------|-------|
| `include/arena.h` | Arena public API |
| `include/asm_utils.h` | strub/asembly yardımcıları (ZeroCallUsedRegs) |
| `include/cet_shstk.h` | CET-SS kilidi + self-test API |
| `include/common.h` | Sabitler, hata kodları, log makroları |
| `include/crypto.h` | Kripto API (KDF, identity, salt) |
| `include/database.h` | SQLite DB API |
| `include/event_loop.h` | Event loop API |
| `include/file_transfer.h` | Dosya transfer API |
| `include/frame_queue.h` | C1 TX frame kuyruğu API |
| `include/landlock_sandbox.h` | Landlock API |
| `include/linenoise.h` | linenoise secure fork API (sodium allocator hook'ları) |
| `include/network.h` | Network API + frame sabitleri |
| `include/noise.h` | Noise API |
| `include/seccomp_policy.h` | Seccomp API |
| `include/state_machine.h` | State/event enum'ları, SM API |
| `include/stdin_handler.h` | Stdin handler API |
| `include/termbox2.h` | Header-only TUI kütüphanesi |
| `include/tui.h` | TUI API (termbox2 ile compile) |
| `include/types.h` | `app_state`, tüm enum'lar, struct'lar |
| `include/frontend.h` | Ortak frontend API (`fe_event`, `frontend_ops`, dispatch) |
| `include/fe_ansi.h` | ANSI backend ops (`fe_ansi_ops`) |
| `include/fe_tui.h` | TUI backend ops (`fe_tui_ops`) |

---

## 3. RX Yolu (Alma)

Tor'dan veri gelişi → ekrana mesaj display. Tam yol:

```
Tor daemon
  ↓ (Tor SOCKS5 → AF_UNIX socket)
event_loop.c:1087 event_loop()           ← epoll_wait()
  ↓
event_loop.c:1540 peer_fd EPOLLIN        ← non-blocking recv() / drain
  ↓
event_loop.c:323  process_peer_frames()  ← frame parsing döngüsü
  ↓
network.c:2100    frame_header_decode()  ← 13-byte header decode
  ↓
  ├─ CTRL frame (handshake) ──→ event_loop.c:386/399 ps->hs kontrolü
  │                               ├─ !ps->hs → peer_proto_fatal (K-14)
  │                               └─ ps->hs && msg_index < 3
  │                                    ↓
  │                              noise.c:1010 handshake_read()
  │                                    ↓
  │                              noise.c:478 symmetric_decrypt_and_hash()
  │                               ├─ initiator msg_index==2: verify_peer_claim() msg2'den ÖNCE
  │                               ├─ msg_index < 3: handshake_write() → writev()
  │                               └─ msg_index >= 3: verify_peer_claim() → TOFU/session
  │                          State: ST_HANDSHAKE_INIT/RESP
  │                          (ps->hs && msg_index >= 3 gelen fazla CTRL sessizce düşürülür)
  │
  ├─ TEXT frame (mesaj) ────→ event_loop.c:699-718 noise_decrypt() + seq doğrulaması
  │                               ↓
  │                          frontend.c:159 ui_print_incoming()
  │                               ↓
  │                          frontend_emit() dispatch —
  │                          fe_ansi.c:331 atomic_message() veya
  │                          fe_tui_ops → tui_chat_append() (tui.c:382)
  │
  └─ FILE frame (dosya) ───→ file_transfer.c:651 file_transfer_handle_rx()
                                  ↓
                             BLAKE2b hash doğrulama (8B size öneki dahil)
                             disk'e yazma (open_recv_file: O_EXCL, O_NOFOLLOW)
```

### 3.1 RX Anahtar Fonksiyonlar

| Fonksiyon | Dosya:Satır | Görev |
|-----------|-----------|-------|
| `event_loop()` | `event_loop.c:792` | Ana döngü, epoll_wait |
| `process_peer_frames()` | `event_loop.c:316` | Frame parsing + routing (static) |
| `peer_proto_fatal()` | `event_loop.c` | H3: protokol ihlali → `EV_CRYPTO_FAIL` fail-closed |
| `frame_trickle_expired()` | `event_loop.c:144` | B1: yarım frame/trickle deadline predikati |
| `frame_header_decode()` | `network.c:1724` | 13-byte header → struct |
| `recv()` | system call | Ham veri okuma |
| `noise_decrypt()` | `noise.c:899` | ChaCha20-Poly1305 IETF AEAD decrypt |
| `handshake_read()` | `noise.c:809` | Noise XX mesaj okuma |
| `file_transfer_handle_rx()` | `file_transfer.c:510` | Dosya frame işleme |
| `ui_print_incoming()` | `frontend.c:149` | Mesaj → fe_event + dispatch |
| `tui_chat_append()` | `tui.c:380` | TUI chat buffer'a ekle |

### 3.2 RX Veri Akışı Detayı

```
1. event_loop() → epoll_wait() → peer_fd EPOLLIN
2. recv(peer_fd, recv_buf + recv_pos, remaining)
   - recv_pos: recv_buf'daki mevcut byte sayısı
   - remaining: RECV_BUF_CAPACITY - recv_pos
   - partial read: sadece mevcut veri kadar okunur
3. process_peer_frames() döngüsü:
   a. recv_pos < sizeof(frame_header)? → break (yetersiz veri)
   b. frame_header_decode() → magic, tip ve payload_len kontrolü; geçersiz
      header/boyut → peer_proto_fatal() (H3 fail-closed; sessiz resync yok)
   c. recv_pos < 13 + payload_len? → break (yarım frame)
   d. Session henüz yoksa TEXT/FILE frame'leri tüketme — recv_buf'da
      bekletilir (TOFU_PENDING sırasında drop edilmez)
   e. H2: frame'in ham 13-byte header'ı memmove'dan ÖNCE `ad` kopyasına
      alınır; decrypt bu AD ile yapılır
   f. payload = recv_buf + 13 (sodium_malloc kopya — swap koruması)
   g. Frame tipine göre routing:
      - CTRL (0x04): handshake nesnesi yoksa → peer_proto_fatal
        ("handshake dışı CTRL frame", K-14); varsa ve msg_index < 3 ise
        handshake_read() + handshake_write(); msg_index >= 3 ise sessiz drop
      - TEXT (0x01): noise_decrypt(ad) → pt (sodium_malloc, mlock) → ui_print_incoming() → safe_msg (malloc, no mlock, anlık) — plain koruması §4.4
      - FILE (0x02): file_transfer_handle_rx() → pt (sodium_malloc) → hash → write
      - ACK (0x03): alındı onayı
   h. recv_pos -= (13 + payload_len) → kalan frame'leri işle
   i. goto a (döngü devam)
```

H2/H3 notu: Transport frame header'ı (magic|type|seq|len) AEAD'nin AD'sidir;
header/AEAD doğrulaması başarısızsa bağlantı fail-closed kapatılır
(`peer_proto_fatal` → `EV_CRYPTO_FAIL`). Handshake CTRL frame'lerinin header'ı
transport AEAD dışında kalır; handshake mesajları kendi Noise şifrelemesiyle
korunur.

---

## 4. TX Yolu (Gönderme)

Kullanıcı girdisi → Tor'a veri gönderme. Tam yol:

```
Kullanıcı (stdin/TUI/linenoise: ln_buf sodium_malloc 4097 mlock — §4.4)
  ↓
stdin_handler.c:875  process_stdin_events() [ln_active→linenoiseEditFeed, pipe→stdin_buf sodium_malloc]
  ↓
stdin_handler.c:383  process_line()         ← komut routing
  ↓
  ├─ /connect ──→ stdin_handler.c:680 socks5_connect()
  │                    ↓
  │               network.c:1500 socks5_connect()
  │                    ↓
  │               Tor SOCKS5 → onion adresi (rate limit + self-connect
  │               + duplicate kontrolünden sonra)
  │
  ├─ /add ─────→ database.c:339 db_add_contact()
  │
  ├─ /msg ─────→ stdin_handler.c:262 send_segmented_message()
  │                    ↓
  │               chunk (sodium_malloc 4097, mlock) — plain koruması §4.4
  │                    ↓
  │               noise.c:892 noise_encrypt() (strub) → ct (sodium_malloc)
  │                    ↓
  │               network.c:1708 frame_header_encode()
  │                    ↓
  │               writev() ile atomic gönderme
  │
  └─ /file ────→ file_transfer.c:227 file_transfer_start()
                       ↓
                  BLAKE2b hash hesapla
                  METADATA'yı kuyruğa commit et
                  frame_queue_arm_tx() → EPOLLOUT
                       ↓
                  file_transfer.c:471 file_transfer_handle_tx()
                  (4KB chunk'ları kuyruğa doldurur)
```

### 4.1 TX Anahtar Fonksiyonlar

| Fonksiyon | Dosya:Satır | Görev |
|-----------|-----------|-------|
| `process_stdin_events()` | `stdin_handler.c:793` | stdin/TUI girdisi oku |
| `process_line()` | `stdin_handler.c:461` | Komut ayrıştır ve yönlendir |
| `send_segmented_message()` | `stdin_handler.c:264` | Uzun mesajı chunk'lara böl |
| `send_segmented_message_to()` | `stdin_handler.c:331` | Belirli peer'a segmentli gönder |
| `nox_next_chunk_size()` | `stdin_handler.c:39` | UTF-8 güvenli chunk noktası bul |
| `noise_encrypt()` | `noise.c:1133` | ChaCha20-Poly1305 IETF AEAD encrypt (H2 AD zorunlu) |
| `frame_header_encode()` | `network.c:2077` | struct → 13-byte wire format |
| `frame_ad()` | `network.c:2095` | H2 AD üreticisi: header → 13-byte wire |
| `write_full()` | `network.c:175` | EINTR retry ile tam yazma (`write_full_timeout` üzerinde) |
| `socks5_connect()` | `network.c:1821` | Tor SOCKS5 bağlantısı + `SO_PEERCRED` doğrulaması |
| `file_transfer_start()` | `file_transfer.c:231` | Dosya transferini başlat (METADATA kuyruğa) |
| `file_transfer_handle_tx()` | `file_transfer.c:476` | 4KB chunk'ları TX kuyruğuna doldur |

### 4.2 TX Frame Yapısı

```
┌──────────────────────────────────────────┐
│ Frame Header (13 byte)                   │
│  magic:   4 byte (0xDEADC0DE)           │
│  type:    1 byte (TEXT=1, FILE=2, ACK=3,│
│                   CTRL=4)                │
│  seq:     4 byte (sequence number)       │
│  payload_len: 4 byte (big-endian)        │
├──────────────────────────────────────────┤
│ Payload (0-4112 byte)                    │
│  şifrelenmiş: ChaCha20-Poly1305 IETF    │
├──────────────────────────────────────────┤
│ MAC (16 byte)                            │
│  Poly1305 authentication tag             │
└──────────────────────────────────────────┘
```

### 4.3 Gönderim (tek TX kuyruğu) ve Kısmi Yazma

TEXT, METADATA ve FILE chunk'ları aynı `tx_frames` kuyruğunu kullanır:
frame önce `frame_queue_reserve()` ile şifrelenip `frame_queue_commit()` ile
sıraya alınır; sokete yazım `frame_queue_flush()` / `send()` ile yapılır.
AF_UNIX `SOCK_STREAM`'de kısa yazma/EAGAIN normaldir; kalan baytlar slotun
`off` alanı korunarak EPOLLOUT ile sürer.

- **TEXT:** mesaj önce atomik preflight'tan geçer; gereken frame sayısı boş
  slotlardan fazlaysa nonce tüketilmeden `NOX_ERR_AGAIN` döner. Mesajın
  parçaları aynı kuyruğa sırayla commit edilir; kuyruk yetmediği için yarım
  mesaj bırakılmaz.
- **METADATA ve FILE chunk:** `file_transfer_start()` METADATA'yı, kuyruk
  doldurucu `file_transfer_handle_tx()` ise 4096 B'lik chunk'ları aynı
  kuyruğa ekler. FILE TX aktifken gelen TEXT de kuyruğa girer; wire sırası
  commit sırasına eşittir. Kuyrukta boş slot yoksa nonce tüketilmeden
  `NOX_ERR_AGAIN` döner.
- **Kalıcı hata:** sıfır dönüş veya `EAGAIN` dışı yazma hatası oturumu
  fail-closed kapatır. Şifrelenmiş frame düşürülemez; nonce rollback yoktur.
- **CTRL (handshake):** kuyruk kurulmadan önce tek `writev`; kısa yazma →
  `EV_HANDSHAKE_ERROR` ve bağlantı fail-closed kapatılır.

> **DB kuyruğu sınırı:** `db_process_queue` satırı, frame yalnız RAM
> kuyruğuna alındıktan sonra siler. Oturum bu arada düşerse mesaj kaybolur;
> kalıcı in-flight işareti C3'ün konusudur. `db_retry_pending` yalnız aynı
> oturumdaki kuyruk doluluğu/DB hatası için yeniden deneme sağlar; bayrak tam
> başarıda temizlenir.

Handshake dışında `writev` kullanılmaz; aşağıdaki iovec örneği yalnız
handshake/CTRL yolu içindir.

```
struct iovec iov[2];
iov[0].iov_base = header;      // 13 byte
iov[0].iov_len  = 13;
iov[1].iov_base = ciphertext;  // payload + MAC
iov[1].iov_len  = payload_len + NOX_MAC_LEN;
writev(peer_fd, iov, 2);       // yalnız handshake; kısa yazma fail-closed
```

### 4.4 Plain Mesaj Yaşam Döngüsü ve Koruma (şeffaf)

```
ln_buf (sodium_malloc, mlock+guard, 4097) ─┐
tui input_buf (.bss, 4096, no mlock) ──────┤
stdin_buf (sodium_malloc, 64KB) ───────────┤→ chunk (sodium_malloc, 4097, mlock) → noise_encrypt(k/n) → frame_queue slot (şifreli frame, .bss) → send() → noise_decrypt → pt (sodium_malloc, mlock) → safe_msg (malloc, no mlock, anlık) / tui chat_lines (strdup/malloc, no mlock, kalıcı)
PIN (sodium_malloc, 130) → master/db/session/static (arena, tek mlock+outer guard+canary) → onion_seed/meta/dh_out (stack, no mlock, sodium_memzero)
file plain_buf (sodium_malloc, 4096, mlock) → immediate sodium_memzero(4096) after encrypt
```

| Aşama | Yer (`file:line`) | Tip | mlock | Wipe | Ömür |
|-------|-------------------|-----|-------|------|------|
| PIN→subkey | `pin_buf:main.c:916` → `master_key:main.c:1055 arena` | sodium→arena | ✓ (tek mlock) | `sodium_memzero+free` / `arena_destroy` | sn → full |
| Girdi | `ln_buf:stdin_handler.c:682` `chunk:283` `pt:event_loop.c:374` | sodium_malloc | ✓ per-alloc guard | `sodium_free` auto | satır |
| Dosya | `plain_buf:file_transfer.c:403` | sodium_malloc | ✓ | `sodium_memzero(4096):517` | chunk |
| Stack kopya | `salt:main.c:1042` `meta[305]:file_transfer.c:275` `dh_out:noise.c:658` | stack | ✗ | `sodium_memzero` manuel | µs |
| UI kalıcı | `chat_lines:tui.c:429 strdup` `safe_msg:fe_ansi.c:404 malloc` | malloc/.bss | ✗ | `sodium_memzero+free` (anlık) / `free` wipe’suz (kalıcı) | kalıcı (scrollback 512) |

Not: `tui chat_lines` ve `safe_msg` bilerek `malloc` — `mlock` yok, `sodium_malloc` değil; mitigasyon `PR_SET_DUMPABLE 0` + `MADV_DONTDUMP`, ispat değil.

---

## 5. Durum Makinesi

### 5.1 Durumlar (peer_state_t)

```c
ST_IDLE              // Bağlantı yok, listener aktif
ST_CONNECTING        // SOCKS5 bağlantısı kuruluyor (outbound)
ST_HANDSHAKE_INIT    // Noise XX handshake başlatıcı (outbound)
ST_HANDSHAKE_RESP    // Noise XX handshake yanıtlayıcı (inbound)
ST_TOFU_PENDING      // Kullanıcı TOFU onayı bekliyor
ST_ACTIVE            // Şifreli kanal aktif — mesajlaşma hazır
ST_FILE_TX           // Dosya gönderimi devam ediyor
ST_FILE_RX           // Dosya alımı devam ediyor
```

### 5.2 Olaylar (peer_event_t)

```c
EV_CONNECT_CMD         // /connect komutu
EV_PEER_ACCEPTED       // accept4() başarılı (inbound)
EV_HANDSHAKE_MSG       // Handshake mesajı alındı
EV_HANDSHAKE_DONE      // Noise XX tamamlandı — TOFU gerekli
EV_SESSION_READY       // Bilinen peer — doğrudan session kur
EV_TOFU_ACCEPTED       // Kullanıcı 'y' dedi
EV_TOFU_REJECTED       // Kullanıcı 'n' dedi
EV_PEER_DISCONNECTED   // Soket kapandı / hata
EV_HANDSHAKE_TIMEOUT   // 30s timeout
EV_HANDSHAKE_ERROR     // Handshake okuma/yazma hatası
EV_FILE_START          // /file komutu → TX başlat
EV_FILE_RX_START       // METADATA frame alındı → RX başlat
EV_FILE_DONE           // Transfer tamamlandı
EV_RATE_LIMIT          // Rate limit aşıldı
EV_SEQ_MISMATCH        // Beklenmeyen sequence number
EV_ARENA_FAIL          // Arena allocation başarısız
EV_TOR_DIED            // Tor process öldü
EV_CRYPTO_FAIL         // AEAD/protokol hatası — fail-closed kopma
```

### 5.3 Geçiş Tablosu (48 geçiş — `transitions[]`, state_machine.c:132)

Gerçek geçiş tablosu kaynak koddan (`src/state_machine.c:132-208`):

```
{ ST_IDLE,           EV_CONNECT_CMD,        ST_HANDSHAKE_INIT, action_connect      }
{ ST_IDLE,           EV_PEER_ACCEPTED,      ST_HANDSHAKE_RESP, action_accept       }
{ ST_HANDSHAKE_INIT, EV_HANDSHAKE_MSG,      ST_HANDSHAKE_INIT, action_hs_process   }
{ ST_HANDSHAKE_RESP, EV_HANDSHAKE_MSG,      ST_HANDSHAKE_RESP, action_hs_process   }
{ ST_HANDSHAKE_INIT, EV_SESSION_READY,      ST_ACTIVE,         action_session_up   }
{ ST_HANDSHAKE_RESP, EV_SESSION_READY,      ST_ACTIVE,         action_session_up   }
{ ST_HANDSHAKE_INIT, EV_HANDSHAKE_DONE,     ST_TOFU_PENDING,   action_tofu_prompt  }
{ ST_HANDSHAKE_RESP, EV_HANDSHAKE_DONE,     ST_TOFU_PENDING,   action_tofu_prompt  }
{ ST_TOFU_PENDING,   EV_TOFU_ACCEPTED,      ST_ACTIVE,         action_tofu_accept  }
{ ST_TOFU_PENDING,   EV_TOFU_REJECTED,      ST_IDLE,           action_cleanup      }
{ ST_ACTIVE,         EV_FILE_START,         ST_FILE_TX,        action_file_begin   }
{ ST_ACTIVE,         EV_FILE_RX_START,      ST_FILE_RX,        action_file_begin_rx}
{ ST_FILE_TX,        EV_FILE_DONE,          ST_ACTIVE,         action_file_end     }
{ ST_FILE_RX,        EV_FILE_DONE,          ST_ACTIVE,         action_file_end     }
{ ST_CONNECTING,     EV_PEER_DISCONNECTED,  ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_INIT, EV_PEER_DISCONNECTED,  ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_RESP, EV_PEER_DISCONNECTED,  ST_IDLE,           action_cleanup      }
{ ST_TOFU_PENDING,   EV_PEER_DISCONNECTED,  ST_IDLE,           action_cleanup      }
{ ST_ACTIVE,         EV_PEER_DISCONNECTED,  ST_IDLE,           action_cleanup      }
{ ST_FILE_TX,        EV_PEER_DISCONNECTED,  ST_IDLE,           action_cleanup      }
{ ST_FILE_RX,        EV_PEER_DISCONNECTED,  ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_INIT, EV_HANDSHAKE_TIMEOUT,  ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_RESP, EV_HANDSHAKE_TIMEOUT,  ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_INIT, EV_HANDSHAKE_ERROR,    ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_RESP, EV_HANDSHAKE_ERROR,    ST_IDLE,           action_cleanup      }
{ ST_ACTIVE,         EV_SEQ_MISMATCH,       ST_IDLE,           action_cleanup      }
{ ST_FILE_TX,        EV_SEQ_MISMATCH,       ST_IDLE,           action_cleanup      }
{ ST_FILE_RX,        EV_SEQ_MISMATCH,       ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_INIT, EV_ARENA_FAIL,         ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_RESP, EV_ARENA_FAIL,         ST_IDLE,           action_cleanup      }
{ ST_IDLE,           EV_TOR_DIED,           ST_IDLE,           action_cleanup      }
{ ST_CONNECTING,     EV_TOR_DIED,           ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_INIT, EV_TOR_DIED,           ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_RESP, EV_TOR_DIED,           ST_IDLE,           action_cleanup      }
{ ST_TOFU_PENDING,   EV_TOR_DIED,           ST_IDLE,           action_cleanup      }
{ ST_ACTIVE,         EV_TOR_DIED,           ST_IDLE,           action_cleanup      }
{ ST_FILE_TX,        EV_TOR_DIED,           ST_IDLE,           action_cleanup      }
{ ST_FILE_RX,        EV_TOR_DIED,           ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_INIT, EV_RATE_LIMIT,         ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_RESP, EV_RATE_LIMIT,         ST_IDLE,           action_cleanup      }
{ ST_IDLE,           EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      }
{ ST_CONNECTING,     EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_INIT, EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      }
{ ST_HANDSHAKE_RESP, EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      }
{ ST_TOFU_PENDING,   EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      }
{ ST_ACTIVE,         EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      }
{ ST_FILE_TX,        EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      }
{ ST_FILE_RX,        EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      }
```

Not: `ST_IDLE + EV_PEER_DISCONNECTED` geçişi tanımlı değildir (ST_IDLE'da zaten bağlantı yok); geçersiz geçişler `NOX_WARN("SM: geçersiz geçiş ...")` ile yok sayılır.

### 5.4 Yaşam Döngüsü Diyagramı

```
Outbound (biz bağlanıyoruz):
  ST_IDLE ──EV_CONNECT_CMD──→ ST_HANDSHAKE_INIT
                                    │
                    ┌───────────────┼───────────────┐
                    ↓               ↓               ↓
            EV_HANDSHAKE_MSG  EV_SESSION_READY  EV_HANDSHAKE_DONE
            (devam)           (bilinen peer)    (yeni peer)
                    ↓               ↓               ↓
            ST_HANDSHAKE_INIT  ST_ACTIVE      ST_TOFU_PENDING
                    ↓                               │
            EV_HANDSHAKE_DONE               ┌───────┼───────┐
                    ↓                       ↓               ↓
            ST_TOFU_PENDING          EV_TOFU_ACCEPTED  EV_TOFU_REJECTED
                    ↓                       ↓               ↓
               (kullanıcı onayı)       ST_ACTIVE         ST_IDLE

Inbound (bize bağlanılıyor):
  ST_IDLE ──EV_PEER_ACCEPTED──→ ST_HANDSHAKE_RESP
                                    │
                    ┌───────────────┼───────────────┐
                    ↓               ↓               ↓
            EV_HANDSHAKE_MSG  EV_SESSION_READY  EV_HANDSHAKE_DONE
                    ↓               ↓               ↓
            ST_HANDSHAKE_RESP  ST_ACTIVE      ST_TOFU_PENDING

ST_IDLE dışındaki tüm durumlarda:
  EV_PEER_DISCONNECTED → action_cleanup() → ST_IDLE
  EV_TOR_DIED → action_cleanup() → ST_IDLE (ST_IDLE'da kalır)
```

### 5.5 Action Fonksiyonları

| Fonksiyon | Dosya:Satr | Görev |
|-----------|-----------|-------|
| `sm_dispatch()` | `state_machine.c:217` | Ana dispatch motoru (linear search) |
| `sm_dispatch_active()` | `state_machine.c:244` | Aktif peer'a event dispatch |
| `action_cleanup()` | `state_machine.c:273` | fd kapat, key sıfırla, arena restore |
| `action_connect()` | `state_machine.c:377` | Outbound connect (stub — /connect stdin_handler.c'de) |
| `action_accept()` | `state_machine.c:385` | Inbound accept (stub — main.c accept4'te) |
| `action_hs_process()` | `state_machine.c:393` | Handshake işleme (stub) |
| `action_tofu_prompt()` | `state_machine.c:401` | TOFU onayı iste |
| `action_tofu_accept()` | `state_machine.c:419` | TOFU onayla: DB'ye kaydet, session kur |
| `action_session_up()` | `state_machine.c:517` | Session hazır (stub) |
| `action_file_begin()` | `state_machine.c:525` | Dosya TX başlat (stub) |
| `action_file_end()` | `state_machine.c:533` | Dosya transferi bitir (stub) |
| `action_file_begin_rx()` | `state_machine.c:541` | Dosya RX başlat (stub) |

---

## 6. Kripto Katmanı

### 6.1 Key Hiyerarşisi

```
PIN (8-128 byte, kullanıcı girdisi)
  ↓
Argon2id (OPSLIMIT_MODERATE, MEMLIMIT_MODERATE)
  ↓ salt: 16 byte (dosyadan veya yeni üretilen)
  ↓
master_key (32 byte) ───→ sodium_malloc guard
  ↓
crypto_kdf_derive_from_key (BLAKE2b)
  ↓
  ├─ db_key (32 byte)            ← NOX_SUBKEY_DB = 1
  ├─ identity_unlock (32 byte)   ← NOX_SUBKEY_IDENTITY_UNLOCK = 2
  ├─ session_key (32 byte)       ← NOX_SUBKEY_SESSION = 3
  └─ onion_seed (32 byte)        ← NOX_SUBKEY_ONION_SEED = 4
```

`onion_seed` ayrıca H-1/H-2 handshake claim imzası için Ed25519 seed olarak
kullanılır; onion adresi ↔ static key bağı bu imzayla kurulur.

Onion adresi artık diskteki `onion.key` dosyasından değil, master_key'den
deterministik türetiliyor (`crypto_derive_onion_seed` ),:
seed → `derive_tor_expanded_key` → Tor `ADD_ONION ED25519-V3:<b64>` KeyBlob.
`crypto_sign_seed_keypair`'ın sk çıktısı `[seed||pub]` olduğu için Tor'un
beklediği `[clamped_scalar||prefix]` formatı expanded key türetmeyle üretilir
(ayrıntı: `crypto.c` içindeki `crypto_derive_onion_seed` ve
`derive_tor_expanded_key`).

**F2 — control fd yaşam döngüsü (2026-11-15):** Her iki HS yolu
`ADD_ONION ... Flags=Detach` kullanır. HS kurulumu ve seed↔adres
doğrulamasından sonra, `epoll`/event loop'a girmeden önce
`tor_close_control_fd()` çağrılır; fd `shutdown(SHUT_RDWR)` + `close` ile
kapatılır ve `state->tor_ctrl_fd = -1` olur. Detached HS Tor süreci
boyunca yaşar. Torrc'de `__OwningControllerProcess <pid>` bulunur; bu,
`PDEATHSIG` yanında orphan Tor'a karşı ikinci savunmadır. `TAKEOWNERSHIP`
gönderilmez (gönderilirse fd kapanınca Tor da kapanırdı). Böylece
Landlock/seccomp sonrası dönemde authenticate edilmiş Tor kontrol
yeteniği kalmaz; shutdown HS sonrası `terminate_and_reap()` ve
PDEATHSIG üzerinden yürür.

### 6.2 Identity Key Çözümü

```
identity.key (disk, XSalsa20-Poly1305 şifreli — crypto_secretbox)
  ↓
crypto_load_identity() ile unlock_key ile çöz
  ↓
Ed25519 secret key (64 byte)
  ↓
crypto_ed25519_to_curve25519() dönüştür
  ↓
my_static_priv (32 byte, Curve25519) → arena'da
my_static_pub  (32 byte, Curve25519) → arena'da
```

### 6.3 Transport Şifreleme

```
Session established:
  session->tx: CipherState (gönderme)
  session->rx: CipherState (alma)

noise_encrypt(session, ad, ad_len, plaintext):
  ChaCha20-Poly1305 IETF AEAD (crypto_aead_chacha20poly1305_ietf)
  nonce: atomic counter (UINT64_MAX taşmasında session yenilenmeli)
         12 byte'a encode_nonce() ile kodlanır
  key: session->tx.k
  AD: frame header'ın ham 13 byte'ı (magic|type|seq|len) — H2, zorunlu
      NULL/0 → -1 (fail-closed)
  → ciphertext + 16 byte MAC

noise_decrypt(session, ad, ad_len, ciphertext):
  ChaCha20-Poly1305 IETF AEAD decrypt
  nonce: atomic counter
  key: session->rx.k
  AD: şifrelemedeki header kopyasının AYNISI — H2
  → plaintext veya ERROR (AD/MAC uyuşmazlığı → -1)
```

H2: header AEAD kapsamına girer; type/seq/len üzerinde oynama tag'i bozar.
**Wire breaking:** eski build'lerle uyumsuz, iki taraf aynı anda güncellenmeli.

### 6.4 Kripto Fonksiyonlar

| Fonksiyon | Dosya:Satr | Görev |
|-----------|-----------|-------|
| `crypto_global_init()` | `crypto.c:142` | libsodium init |
| `crypto_derive_master_key()` | `crypto.c:180` | PIN → Argon2id → master_key |
| `crypto_derive_subkeys()` | `crypto.c:232` | master_key → 4 subkey (NOX_SUBKEY_DB=1, IDENTITY_UNLOCK=2, SESSION=3, ONION_SEED=4) |
| `crypto_derive_onion_seed()` | `crypto.c:277` | master_key → onion seed (deterministik, D1/D2) |
| `derive_tor_expanded_key()` | `crypto.c:304` | onion seed → Tor ADD_ONION KeyBlob (3. tur KRİTİK düzeltme) |
| `crypto_load_or_create_salt()` | `crypto.c:349` | Salt yönetimi (atomic write) |
| `crypto_generate_identity()` | `crypto.c:495` | Ed25519 keypair üret + şifrele |
| `crypto_load_identity()` | `crypto.c:633` | identity.key çöz ve yükle (secretbox) |
| `crypto_ed25519_to_curve25519()` | `crypto.c:722` | Ed25519 → Curve25519 dönüştür |
| `crypto_onion_pubkey()` | `crypto.c` | Onion adresinden Ed25519 pub + checksum doğrula |
| `crypto_onion_sign()` | `crypto.c` | Onion seed'iyle handshake claim'ini imzala |
| `crypto_onion_verify()` | `crypto.c` | Peer claim imzasını doğrula (H-1) |
| `cipher_encrypt()` | `noise.c:79` | ChaCha20-Poly1305 IETF AEAD encrypt |
| `cipher_decrypt()` | `noise.c:112` | ChaCha20-Poly1305 IETF AEAD decrypt |

ServiceID ↔ static pub bağı (H-1/H-2): `crypto_onion_pubkey()` adresten
Ed25519 pub'ı çıkarır ve onion checksum'ını doğrular; `crypto_onion_sign()`
onion seed'iyle claim'i imzalar; `crypto_onion_verify()` peer claim'ini
doğrular. Böylece self-asserted onion iddiası yerine kriptografik bağ
kurulur.

---

## 7. Noise Protokolü

### 7.1 Pattern: XX_25519_ChaChaPoly_BLAKE2b

```
Prologue: "Live Libre or Die" (sabit, her iki taraf için aynı — src/noise.c, `handshake_init()`)

Msg0 (Initiator → Responder):
  e (ephemeral key, 32 byte)
  payload: boş

Msg1 (Responder → Initiator):
  e (ephemeral key, 32 byte)
  ee (DH: re_re)
  s (static key, 32 byte, encrypted)
  es (DH: re_si)
  payload: 127 byte claim [ver(1)|onion(62)|sig(64)] — responder

Msg2 (Initiator → Responder):
  se (DH: si_re)
  s (static key, 32 byte, encrypted)
  payload: 127 byte claim [ver(1)|onion(62)|sig(64)] — initiator
```

H-1/H-2 claim:

```
sig = Ed25519_Sign(onion_seed, "noxtor-bind-v1" || onion || my_static_pub)
```

Doğrulayan taraf pubkey'i onion adresinden çıkarır; böylece onion adresi ↔
static key bağı kriptografik olarak doğrulanır.

### 7.2 SymmetricState İşlemleri

```
Init:  h = BLAKE2b("Noise_XX_25519_ChaChaPoly_BLAKE2b")
       ck = h

MixHash(data):    h = BLAKE2b(h || data)
MixKey(ikm):      (ck, k) = HKDF(ck, ikm)
EncryptAndHash(plaintext):
  ciphertext = ChaPoly(k, nonce++, AD=h, plaintext)
  h = BLAKE2b(h || ciphertext)
  return ciphertext

Split():  (tx, rx) = HKDF(ck, "")
          → iki bağımsız CipherState
```

### 7.3 Noise Fonksiyonlar

| Fonksiyon | Dosya:Satr | Görev |
|-----------|-----------|-------|
| `handshake_init()` | `noise.c:648` | XX handshake başlat |
| `handshake_write()` | `noise.c:830` | Sıradaki handshake mesajını yaz |
| `handshake_read()` | `noise.c:1010` | Gelen handshake mesajını oku |
| `handshake_is_complete()` | `noise.c:1066` | Handshake tamamlandı mı? |
| `handshake_split()` | `noise.c:1073` | Session'a dönüştür |
| `hs_build_claim_payload()` | `event_loop.c` | H-1/H-2 claim üret + imzala |
| `verify_peer_claim()` | `event_loop.c` | Peer claim'ini doğrula (static) |
| `noise_encrypt()` | `noise.c:1133` | Transport encrypt (H2 AD zorunlu) |
| `noise_decrypt()` | `noise.c:1156` | Transport decrypt (H2 AD zorunlu) |
| `symmetric_init()` | `noise.c:238` | SymmetricState başlat |
| `symmetric_mix_hash()` | `noise.c:263` | MixHash |
| `symmetric_mix_key()` | `noise.c:440` | MixKey (HKDF) |
| `symmetric_encrypt_and_hash()` | `noise.c:463` | EncryptAndHash |
| `symmetric_decrypt_and_hash()` | `noise.c:478` | DecryptAndHash |
| `symmetric_split()` | `noise.c:560` | Split → tx/rx CipherState |

---

## 8. Dosya Transferi

### 8.1 TX Akışı

```
/file /path/to/file
  ↓
file_transfer_start()                    [file_transfer.c:227]
  ├─ open(filepath, O_RDONLY)
  ├─ fstat() → dosya boyutu
  ├─ BLAKE2b hash hesapla (boyut dahil)
  ├─ boş kuyruk slotu yoksa → NOX_ERR_AGAIN (nonce tüketilmez)
  ├─ METADATA frame'ini kuyruğa commit et:
  │    type=FILE, subtype=METADATA
  │    payload: filename_len(1) + filename + filesize(8) + hash(32)
  └─ frame_queue_arm_tx() → EPOLLOUT
  ↓
file_transfer_handle_tx()                [file_transfer.c:471]
  ├─ boş slot kadar read(fd, chunk, 4096)
  ├─ noise_encrypt(chunk) + frame_queue_commit()
  ├─ sent_bytes'i commit sonrası artır
  └─ kuyruk dolduysa dur; EPOLLOUT ile devam
  ↓
frame_queue_flush()                      [event_loop.c EPOLLOUT]
  ├─ kısmi yazım → slot.off korunur, NOX_ERR_AGAIN
  └─ sıfır/kalıcı hata → EV_PEER_DISCONNECTED (nonce rollback yok)
  ↓
Tamamlandı:
  ├─ sent_bytes == total_size VE kuyruk boş
  ├─ transfer kaynaklarını bırak
  └─ State: ST_FILE_TX → ST_ACTIVE
```

### 8.2 RX Akışı

```
FILE frame geldi → process_peer_frames()
  ↓
file_transfer_handle_rx()                [file_transfer.c:510]
  ├─ METADATA frame?
  │    ├─ dosya adını sanitize et (whitelist filter)
  │    ├─ downloads_dir_fd ile openat() (TOCTOU koruması)
  │    ├─ O_EXCL + O_NOFOLLOW ile aç
  │    ├─ hash_obj = BLAKE2b_init()
  │    └─ State: ST_ACTIVE → ST_FILE_RX
  │
  └─ DATA frame?
       ├─ write_to_file(fd, data, len)
       ├─ BLAKE2b_update(hash_obj, data, len)
       └─ chunk sayacı × 4096 ≥ filesize?
            ├─ Hayır → devam
            └─ Evet → BLAKE2b_final()
                      hash eşleşiyor mu?
                      ├─ Evet → dosya tamam
                      ├─ Hayır → dosyayı sil, hata
                      └─ State: ST_FILE_RX → ST_ACTIVE
```

### 8.3 Dosya Transferi Güvenlik Önlemleri

| Önlem | Açıklama |
|-------|----------|
| `sanitize_filename()` | Path traversal engeli, whitelist karakter |
| `O_EXCL` | Yarış koşulu: dosya zaten varsa hata |
| `O_NOFOLLOW` | Symlink izleme engeli |
| `openat()` | TOCTOU koruması: fd-based erişim |
| `verify_downloads_dir_fd()` | Downloads dizini symlink değil, UID eşleşmesi |
| `NOX_MAX_FILE_SIZE` | Tek dosya 100 GiB kotası; aşım → `NOX_ERR_QUOTA` |
| `file_transfer_chunk_expired()` | Chunk stall timeout'u (saat enjekte edilebilir) |
| BLAKE2b hash | Dosya bütünlük doğrulaması |
| `file_transfer_cleanup()` | Kısmi dosyaları sil |

METADATA ve FILE chunk'ları ortak `frame_queue` üzerinden gönderilir; kısmi
yazımda slot `off` alanı korunur, EPOLLOUT ile devam edilir. Kalıcı yazma
hatası oturumu fail-closed kapatır. K-28/T-03 kapanmıştır (T-03 regresyonu
`test_tx_metadata_partial_no_disconnect`).

### 8.4 Dosya Transferi Fonksiyonlar

| Fonksiyon | Dosya:Satr | Görev |
|-----------|-----------|-------|
| `file_transfer_start()` | `file_transfer.c:231` | TX başlat, METADATA'yı kuyruğa al |
| `file_transfer_handle_tx()` | `file_transfer.c:476` | TX kuyruğunu chunk'larla doldur |
| `file_transfer_handle_rx()` | `file_transfer.c:651` | RX frame işle |
| `file_transfer_check_quota()` | `file_transfer.c:30` | Tek dosya boyut kotası |
| `file_transfer_chunk_expired()` | `file_transfer.c:897` | Chunk stall timeout predikati |
| `file_transfer_cleanup()` | `file_transfer.c:909` | Temizlik |
| `sanitize_filename()` | `file_transfer.c:44` | Dosya adı temizleme |
| `verify_downloads_dir_fd()` | `file_transfer.c:99` | Downloads dizin doğrulama (fd tabanlı) |
| `open_recv_file()` | `file_transfer.c:587` | Güvenli dosya açma |
| `write_to_file()` | `file_transfer.c:569` | Kısmi yazma yardımı |

---

## 9. TUI Katmanı

### 9.1 İki Mod

| Mod | Derleme | Kullanım |
|-----|---------|----------|
| ANSI Terminal | `make` (varsayılan) | stdout/stdin, ANSI escape |
| termbox2 TUI | `make TUI=1` | 3 panel layout, truecolor |

### 9.2 TUI Layout

```
┌─────────────────┬──────────────────────────────────────┐
│   KONTAKTLAR    │              SOHBET                   │
│                 │                                      │
│  ● alice (ON)   │  alice: Merhaba!                      │
│  ○ bob          │  Sen: Nasılsın?                       │
│  ○ charlie      │  alice: İyiyim, teşekkür             │
│                 │                                      │
│                 │                                      │
├─────────────────┴──────────────────────────────────────┤
│ nox> ▌                                                 │
└────────────────────────────────────────────────────────┘
```

### 9.3 TUI Fonksiyonlar

| Fonksiyon | Dosya:Satr | Görev |
|-----------|-----------|-------|
| `tui_init()` | `tui.c:160` | termbox2 başlat |
| `tui_shutdown()` | `tui.c:219` | Temizlik |
| `tui_resize()` | `tui.c:234` | Terminal yeniden boyutlandırma |
| `tui_draw_sidebar()` | `tui.c:296` | Kontakt listesi çiz |
| `tui_draw_chat()` | `tui.c:497` | Sohbet paneli çiz |
| `tui_draw_input()` | `tui.c:549` | Giriş paneli çiz |
| `tui_refresh_all()` | `tui.c:589` | Tam yeniden çizim |
| `tui_chat_append()` | `tui.c:382` | Chat buffer'a ekle |
| `tui_chat_append_colored()` | `tui.c:388` | Renkli chat buffer |
| `tui_handle_input()` | `tui.c:607` | Klavye girdisi işle |
| `tui_print_welcome()` | `tui.c:188` | Hoşgeldin mesajı |
| `tui_load_contacts()` | `tui.c:269` | DB'den kontakt yükle (static) |

### 9.4 UI Fonksiyonlar (Faz 1: `ui.c` → `frontend.c` + `fe_ansi.c` split)

`ui_print_*` public sarmalayıcılar artık `frontend.c`'dedir: filtre/vsnprintf
+ `fe_event` doldurma + **tek dispatch** (`frontend_emit`). Asıl çizim
backend'de: varsayılan `fe_ansi_ops` (statik registration), TUI aktifse
`fe_tui_ops` override (`main.c` registration; cleanup'ta `frontend_reset()`).

| Fonksiyon | Dosya:Satır | Görev |
|-----------|-----------|-------|
| `ui_init()` | `fe_ansi.c:105` | Tema ayarla (`g_ansi.theme`) |
| `clear_prompt_area()` | `fe_ansi.c:163` | Prompt alanını temizle |
| `ui_print_prompt()` | `fe_ansi.c:296` | Prompt çiz (static — dış çağrı 0) |
| `atomic_message()` | `fe_ansi.c:399` | Atomik terminal çıktısı (static; FE_MSG_IN/OUT render) |
| `render_progress()` | `fe_ansi.c:523` | İlerleme çubuğu (static; FE_PROGRESS render) |
| `ui_print_incoming()` | `frontend.c:149` | Filtre + fe_event + dispatch |
| `ui_print_outgoing()` | `frontend.c:160` | Giden mesaj → dispatch |
| `ui_print_system()` | `frontend.c:171` | Sistem mesajı → dispatch (T-02 strip) |
| `ui_print_error()` | `frontend.c:188` | Hata mesajı → dispatch (T-02 strip) |
| `ui_print_progress()` | `frontend.c:207` | Dosya transfer ilerleme → dispatch |


NOT: FE_SYSTEM/FE_ERROR yolları da `atomic_message` ile aynı `ui_strip_ansi`
temizliğinden geçer; ESC/C0 (TAB hariç) terminal injection'ını engeller.
Çıktıda CR/LF boşluğa katlanır, C1 ve bidi kontrol kodları düşürülür; stdin `ui_strip_input` ile aynı temizliği yapar
ama satır sonlarını korur. `test_frontend` 19/19, `test_ansi_strip` 19/19, `test_attack_chain` 2/2.

---

## 10. Güvenlik Savunma Katmanları

### 10.1 Katman Haritası

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Uygulama Güvenliği                             │
│  • Arena honeypot canaries (key'ler arası sahte keyler) │
│  • sodium_memzero() ile hassas veri sıfırlama           │
│  • PR_SET_DUMPABLE=0 (core dump engeli)                 │
│  • K-14: handshake dışı CTRL → fail-fast kapatma        │
├─────────────────────────────────────────────────────────┤
│ Layer 6: Kripto Güvenliği                               │
│  • Argon2id (memory-hard KDF)                           │
│  • ChaChaPoly-1305 AEAD (transport)                     │
│  • Ed25519 → Curve25519 dönüşümü                        │
│  • Sabit zamanlı karşılaştırma (sodium_memcmp)          │
├─────────────────────────────────────────────────────────┤
│ Layer 5: Bellek Güvenliği                               │
│  • Arena: mmap + mlock (MAP_LOCKED kaldırıldı) + guard  │
│  • MADV_DONTFORK (fork'ta kopyalanma)                   │
│  • MADV_DONTDUMP (core dump'ta gizleme)                 │
│  • Canary: arena bütünlük kontrolü                      │
│  • T-05: çift arena_init → NOX_ERR_STATE (fail-closed)  │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Dosya Güvenliği                                │
│  • Landlock LSM:RW: erişilebilir dizinler beyaz liste   │
│    (available=ABI detectable, active=restrict_self sonrası — is_available usable değil) │
│  • F1/ABI≥9: pathname Unix connect kısıtlı; yalnız     │
│    Tor socks.sock inode'una RESOLVE_UNIX istisnası      │
│    (openat(tor_data_fd,"socks.sock"), O_NOFOLLOW,       │
│    st_nlink==1; Tor kimliği bu istisnayla kanıtlanmaz)  │
│  • ABI≥4: TCP bind/connect default-deny (kural yok)     │
│  • ABI≥10: UDP bind/connect/send reddedilir (kural yok) │
│  • F3: config yalnız READ_FILE|READ_DIR; silme yalnız  │
│    tor_data_<pid> (REMOVE_FILE|REMOVE_DIR); torrc orada │
│  • F2: Tor control fd HS + seed↔adres doğrulaması sonrası│
│    kapatılır; HS Flags=Detach ile yaşar                 │
│  • F5: Landlock fail-closed — eksik fd, init OK ama     │
│    !active ve NOX_ERR_CONFIG abort; --allow-unsandboxed- │
│    fs yalnız UNSUPPORTED için                           │
│  • config RO: identity.key/salt event loop’ta okunabilir (şeffaf, bilerek — şifreli, HS sonrası RAM-only) │
│  • O_NOFOLLOW: symlink izleme engeli                    │
│  • O_EXCL: yarış koşulu koruması                        │
│  • TOCTOU: openat() + fd-based erişim                   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Ağ Güvenliği                                  │
│  • AF_UNIX socket (AF_INET engelli)                     │
│  • Tor SOCKS5 proxy üzerinden iletişim                  │
│  • SO_PEERCRED: Tor control + SOCKS peer PID/UID        │
│    çekirdekten doğrulanır (bulgu 2.1/2.1b)              │
│  • Seccomp stage 3: AF_INET, AF_INET6, TCP, UDP engelli│
│  • writev: TEXT kuyruk/EPOLLOUT, CTRL fail-closed       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Sistem Çağrısı Kısıtlamaları                  │
│  • Seccomp stage 1 (constructor, main.c:141):          │
│    process_vm_readv/writev, ptrace, io_uring_setup/    │
│    enter/register, userfaultfd, perf_event_open, bpf,  │
│    kexec_file_load, finit_module, personality          │
│  • Seccomp stage 2 (Tor spawn sonrası, main.c:1301):   │
│    fork, vfork, execve, execveat, mount, umount2,      │
│    pivot_root, swapon, swapoff, init_module,           │
│    delete_module, sethostname, setdomainname, keyctl,  │
│    unshare, setns, reboot + fs api + clone (thread     │
│    filter) + prctl (8 tehlikeli option) + raw socket   │
│  • Seccomp stage 3 (event loop başı, event_loop.c:481):│
│    symlink/link/chmod/chown, clone, socket() allowlist:│
│    domain != AF_UNIX → KILL (tüm aile sınıfı),         │
│    W^X (mprotect/mmap PROT_EXEC), SysV IPC, memfd      │
├─────────────────────────────────────────────────────────┤
│ Layer 1: Process İzolasyonu                             │
│  • CET-SS: shadow stack kilidi + fork-CP self-test      │
│  • TSYNC: 32-bit seccomp bypass engeli                  │
│  • NO_NEW_PRIVS: setuid escalation engeli               │
│  • PR_SET_DUMPABLE=0: /proc/PID/mem engeli              │
└─────────────────────────────────────────────────────────┘
```

**Landlock maskeleme semantiği (LL-03):** `nox_ll_compute_rule_rights`
içindeki `wanted & handled` yalnızca `allowed_access ⊆ handled_access_fs`
invariant'ını sağlar ve `landlock_add_rule` EINVAL'ini önler. Bu bir
kısıtlama garantisi değildir: `handled` dışındaki bir hak Landlock
tarafından uygulanmaz. Örneğin ABI<3'te `TRUNCATE` kural maskesinden
düşer, ama truncate hiç kısıtlanmaz; `landlock_sandbox_init()` bu
degraded modu sessizce geçmez, `NOX_WARN` ile tek satır açar
(`ABI vN < 3 — TRUNCATE kısıtlanamıyor`; DEBUG'da `handled`/`handled_net`/
`scoped` hex ayrıntı satırı da basılır). ABI < 6'da abstract Unix scope
uyarısı da basılır. Sandbox öncesi açılmış fd'ler de (F4) geriye dönük
kapsanmaz. Ayrıntı: `src/landlock_sandbox.c` ve
`include/landlock_sandbox.h` yorumları; `test_landlock_rights` **41/41**.

**F1 ABI notu:** Pathname Unix `connect` kısıtı yalnız Landlock ABI ≥ 9
(Linux 7.1+) ile etkindir. ABI < 9'da dosya sistemi sınırlaması çalışır,
ancak pathname Unix soketlerine `connect` kısıtlanamaz; uygulama görünür
uyarı basar. `--require-landlock-resolve-unix` bu durumda fail-closed
yapar.

**F1 socks istisnası (2026-12-18):** ABI ≥ 9'da `socks_fd`, doğrulanmış
`state->tor_data_fd` anchor'ına
`openat(tor_data_fd, "socks.sock", O_PATH|O_NOFOLLOW|O_CLOEXEC)` ile
bağlanır; ad tek bileşendir (boş, `/`, `.`, `..` reddedilir) ve `fstat`
`S_ISSOCK`, `st_uid == geteuid()`, `st_nlink == 1` kontrollerini yapar.
`landlock_sandbox_init()` aynı nlink kontrolünü tekrarlar. Bu, istisnanın
yol/TOCTOU yüzeyini daraltır ve hardlink'li soketi reddeder; **Tor
endpoint kimliğini kanıtlamaz** — gerçek SOCKS bağlantısının peer PID/UID
doğrulaması `socks5_connect()`/`tor_verify_peer()` (`SO_PEERCRED`)
tarafında kalır. Sözleşme testleri: `test_landlock_openat` **14/14**,
`test_landlock_rights` **41/41**, `test_landlock_gate` **107/107**.

**Eski header UAPI uyumu (2026-12-23):** `include/landlock_sandbox.h`
`REFER` (`1ULL<<13`), `TRUNCATE` (`1ULL<<14`), `IOCTL_DEV` (`1ULL<<15`),
`RESOLVE_UNIX` (`1ULL<<16`) ve `SCOPE_ABSTRACT_UNIX_SOCKET` (`1ULL<<0`)
bitlerini upstream UAPI sabit değerleriyle fallback tanımlar;
`landlock_sandbox_init()` bunları runtime ABI kapılarıyla ekler
(REFER ABI ≥ 2, TRUNCATE ≥ 3, IOCTL_DEV ≥ 5, abstract scope ≥ 6,
RESOLVE_UNIX ≥ 9). Ruleset attribute olarak ilk üç `__u64` alanı
(`handled_access_fs`/`handled_access_net`/`scoped`, 24 byte, offset
0/8/16, statik assert'li) taşıyan `struct nox_ll_ruleset_attr` kullanılır:
eski header'la derlenen binary de runtime ABI ≥ 6 olduğunda scope bitini
gönderebilir. Kernel `copy_struct_from_user` kendi struct'ından küçük
size'ı sıfırla genişletir, kendi struct'ını aşan sıfır trailing byte'ları
kabul eder, sıfır olmayan trailing byte'lara `E2BIG` döner. `NOX_LL_NET_*`
makro seti eksik pre-6.7 header'larda debug `#warning`, release `#error`
kapısını korur.

**Abstract Unix scope (ABI ≥ 6 / Linux 6.12+):** ABI ≥ 6'da `scoped =
LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` ruleset'e yazılır; domain dışında
kalmış abstract `AF_UNIX` soketlere `connect()` `EPERM` ile reddedilir
(pathname `RESOLVE_UNIX` reddindeki `EACCES`'ten farklı errno). ABI < 6'da
scope yoktur, `NOX_WARN("landlock: ABI vN < 6 — abstract Unix soket
kısıtlaması yok")` basılır; seccomp `AF_UNIX` allowlist'i uygulanmaya
devam eder ama abstract Unix soketler Landlock tarafından kısıtlanamaz.
Abstract `connect()` entegrasyonu `test_landlock_rights` **41/41** içinde
doğrulanır (listener sandbox öncesi açılır).

**Landlock ağ katmanı (TCP ABI ≥ 4 / Linux 6.7+, UDP ABI ≥ 10 / Linux 7.2+):**
`handled_access_net` ABI ≥ 4'te `LANDLOCK_ACCESS_NET_BIND_TCP |
LANDLOCK_ACCESS_NET_CONNECT_TCP`, ABI ≥ 10'da ek olarak
`LANDLOCK_ACCESS_NET_BIND_UDP | LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP`
olarak ayarlanır ve **hiç `LANDLOCK_RULE_NET_PORT` kuralı eklenmez**; bu,
tüm TCP `bind`/`connect` ve UDP `bind`/`connect`/`sendto`/`sendmsg`
çağrılarının default-deny olması demektir. UDP'de `CONNECT_SEND_UDP` hem
`connect()` ile hedef port atamayı hem de `sendto()`/`sendmsg()` ile paket
göndermeyi kapsar; ilk datagram veya hedef atama otomatik ephemeral bind
tetikleyebildiğinden `BIND_UDP` de handled'dır. Parent hiç TCP/UDP
kullanmaz (Tor ayrı süreç, IPC AF_UNIX); seccomp `socket()`'i zaten
engellediği için bu katman öncelikle sandbox öncesi açılmış fd'lerin
sonraki `connect`/`bind`/`send` çağrılarını kapatır. Gelecekte parent'a
TCP/UDP eklenirse `LANDLOCK_RULE_NET_PORT` ile port istisnası zorunludur.
ABI < 4'te alan sıfır kalır; eski header'larda TCP makroları `#ifdef`,
UDP makroları TCP makrosu varsa UAPI sabit değerleriyle fallback + `#ifdef`
ile korunur (ABI < 10'da runtime'da eklenmez).

**Sessiz düşme yok ve log gerçek kapsamı söyler (2026-12-19):**
`nox_ll_net_rights_for_abi(abi)` ağ kapsamını saf olarak hesaplar (ABI < 4:
TCP yok; ABI 4-9: UDP yok; ABI ≥ 10: TCP+UDP). Eksik kapsam dallarında
`NOX_WARN("landlock: ağ kısıtı yok — ...")` basılır: ABI < 4'te TCP,
ABI 4-9'da UDP (Linux 7.2+ gerekli), eski header'da `LANDLOCK_ACCESS_NET_*`
makro yokluğu; `handled_net == 0` için ayrıca savunma amaçlı uyarı vardır.
`handled`, `handled_net` ve `scoped` hex logu ile ağ kapsamı başarı logu
yalnız `NOX_DEBUG` ile basılır; release'te `NOX_DEBUG` derlenmeden
çıktığı için bu satırlar görünmez ve yalnız `sandbox aktif` özeti kalır
(minimal release hex `NOX_INFO` satırı bilinçli olarak yoktur). Ağ kapsamı
logu yalnız gerçekten handled olan kapsamı yazar: ABI ≥ 10'da TCP
bind/connect ve UDP bind/connect/send; ABI 4-9'da TCP bind/connect
reddedilir ve **UDP kısıtsız** denir (UDP/send reddedildi denmez); ABI < 4'te
sahte ağ reddi logu yoktur. Eski (pre-6.7) header'la release build (`-DNDEBUG`)
`include/landlock_sandbox.h` içinde `#error` verir; debug build `#warning`
ile devam eder ve runtime'da `ağ kısıtı yok` uyarısını basar.
`test_landlock_rights` **41/41**: ABI kapsam matrisi (saf), ABI ≥ 4'te TCP
`connect`/`bind`, ABI ≥ 10'da UDP `bind`/`connect`/`sendto` → `EACCES`,
ABI ≥ 6'da abstract Unix `connect` → `EPERM`, config/downloads fd
doğrulaması, başarısız ikinci init sonrası `active=false` ve init
log/uyarı regresyonlarını doğrular.

**F5 fail-closed matrisi:** `landlock_fs_policy_decide()` (`src/landlock_sandbox.c`)
eksik config/downloads fd'sini, `init OK` olmasına rağmen `!landlock_is_active()`
durumunu ve `NOX_ERR_CONFIG`/diğer hataları **abort** eder.
`--allow-unsandboxed-fs` yalnız `NOX_ERR_LANDLOCK_UNSUPPORTED` + `!active`
durumunda uyarıyla devam sağlar; diğer hataları bypass etmez. ABI probe'unda
`ENOSYS`/`EOPNOTSUPP` unsupported, diğer hatalar config hatası sayılır
(`landlock_syscall_status()` saf yardımcısı). Karar matrisi
`tests/test_landlock_policy.c` ile **14/14** doğrulanır; ABI errno
sınıflandırması ve `event_loop_landlock_gate()` üzerinden gerçek abort
yolu (`state->running = false`, init/socks sırası) fake ops ile
`tests/test_landlock_gate.c` içinde **107/107** doğrulanır; iki test de
kernel gerektirmez. `landlock_sandbox_init()` ayrıca config/downloads/
tor_data fd'lerini `fstat` + `S_ISDIR` + `st_uid == geteuid()` ile
doğrular (socks fd ABI ≥ 9'da ek olarak `S_ISSOCK`/UID/`nlink == 1`),
her init başında `s_landlock_active=false` yapar ve başarısız ikinci
init sonrası `active=false` kalır. ABI uyarılarının tek kaynağı
`landlock_sandbox_init()`'tir; `event_loop_landlock_gate()` ABI < 9'da
yalnız TUI `ui_print_error` gösterir (mükerrer F1 `NOX_WARN` yok).

**Android/arm64 build ayrımı:** Yalnız `make android release` build'i
`-DNOX_PLATFORM_ANDROID` tanımlar. `android` goal'ı platformu otomatik
seçer; ayrıca `PLATFORM=` değişkeni gerekmez. Build, normal `make release`
ile aynı `RELEASE_FLAGS` + `RELEASE_LINK` sertleştirmesini kullanır
(PIE/RELRO/BIND_NOW/noexec stack/CET/`-fhardened`/LTO); fark seccomp,
Landlock ve x86 CET/CPUID asm'inin dışlanmasıdır. `include/common.h` bu
makroyu `NOX_NO_LANDLOCK` + `NO_SECCOMP` + `NOX_NO_X86_ASM`'e çevirir;
`Makefile` `NOX_NO_X86_ASM`'i include sırasına duyarlı olmasın diye
derleme komutuna da açıkça verir. `src/seccomp.c` derlenmez, uygulama
Landlock katmanı kurmaz. `src/main.c` stage 2 ve `src/event_loop.c`
stage 3, Landlock init dalı atlandığını log'lar. `include/asm_utils.h`
RDTSC/CPUID yardımcılarını derlemez; `cpu_has_shstk()`/`cpu_has_ibt()`
`false` döner. `src/cet_shstk.c` x86 gövdesi yerine
`cet_ss_lock_and_verify()` → `CET_SS_UNSUPPORTED` stub'ı derler;
`src/main.c` CET self-test'ini atlar ve CPUID yerine Android bilgi
log'u basar. Generic süreç sertleştirmesi (`PR_SET_NO_NEW_PRIVS`,
`PR_SET_DUMPABLE`, `RLIMIT_CORE`; `PR_SET_MDWE` best-effort) Android
profilinde de derlenir ve uygulanır; `NO_SECCOMP` artık
`no_new_privs`'i kapatmaz. Android'de kernel/zygote seccomp'u + SELinux
dosya kısıtları kullanılır. `__aarch64__`/`__ANDROID__` otomatik
algılaması yoktur; varsayılan Linux/x86 build'inde bu makrolar
tanımsızdır ve davranış değişmez.

**Gelecek yerel Unix IPC için not (13 Kasım 2026, upstream doğrulama turu):**
ABI ≥ 9'da `RESOLVE_UNIX` istisna listesi **yalnız Tor'un `socks.sock`
inode'unu** kapsar (`src/landlock_sandbox.c`). Yeni bir **yerel pathname
Unix soketi** (ör. frontend/GTK IPC) eklenecekse aynı kural listesine
girmezse bağlantı `EACCES` ile reddedilir → istisna listesinin genişletilmesi
gerekir. Peer trafiği etkilenmez: karşı tarafın `listen.sock`'una Tor
(sandbox domain dışında) bağlanır. Kayıt: `docs-priv/KONSOLIDE-BULGULAR.md`
§18.3 (D-3).

**Landlock ABI eşlemesi (upstream `landlock(7)`, man-pages 6.19):**
ABI 1 = 5.13 · 2 = 5.19 (`REFER`) · 3 = 6.2 (`TRUNCATE`) · 4 = 6.7 (TCP) ·
5 = 6.10 (`IOCTL_DEV`) · 6 = 6.12 (`SCOPE_*`) · 7 = 6.15 (log bayrakları) ·
8 = **7.0** (`TSYNC`) · 9 = **7.1** (`RESOLVE_UNIX`) · 10 = **7.2** (UDP).
Kullanılan özellikler ABI'ye göre koşullu eklenir; ABI 10'un UDP ağ
hakları (`BIND_UDP`/`CONNECT_SEND_UDP`) ABI ≥ 10'da kullanılır; `quiet_*`,
ABI 11 `NO_NEW_PRIVS` ve ABI 12 capability/namespace izinleri **bilinçli
olarak kullanılmıyor** — gerekçe ve güncel durum:
`docs-priv/KONSOLIDE-BULGULAR.md` §18.5 (L-3).

### 10.2 Seccomp Aşamaları

Seccomp-bpf additive'tir: stage 1 kuralları kalıcıdır, her stage yalnızca yeni kural ekler. `seccomp_policy_load(stage)` (seccomp.c:333) — `SCMP_ACT_KILL_PROCESS` (SIGSYS). TSYNC zorunludur (`SCMP_FLTATR_CTL_TSYNC`, seccomp.c:364): ayarlanamazsa politika yüklenmez ve hata döner (fail-closed) — sessiz kısmi filtre uygulanmaz.

```
Stage 1 (constructor, main.c:159 — main'den önce):
  process_vm_readv, process_vm_writev          ← process memory okuma engeli
  ptrace (yalnızca NDEBUG)                     ← attach engeli
  io_uring_setup, io_uring_enter, io_uring_register
  userfaultfd, perf_event_open                 ← kernel CVE / timing yüzeyi
  bpf, kexec_file_load, finit_module           ← kernel injection
  personality                                  ← ABI bypass engeli

Stage 2 (Tor spawn sonrası, main.c:1474 — fork/execve artık gerekmez):
  execve, execveat, fork, vfork                ← process manipulation
  acct                                         ← telemetri vektörü
  pidfd_open, process_madvise, kcmp
  io_setup, io_destroy, io_submit, io_cancel,
  io_getevents, io_pgetevents             ← legacy AIO (io_uring gibi kapalı)
  mount, umount2, fsopen, fsconfig, fsmount, fspick,
  move_mount, open_tree, umount, pivot_root,
  open_by_handle_at                            ← filesystem API
  reboot, sethostname, setdomainname, kexec_load
  init_module, delete_module
  unshare, setns                               ← namespace
  swapon, swapoff
  request_key, add_key, keyctl
  nfsservctl, quotactl
  + özel kurallar:
    clone: CLONE_THREAD biti set değilse KILL (pthread_create izinli,
           fork/vfork yolu kapatılır — H-2 fix)
    clone3: ENOSYS döner (tamamen etkisizleştirilir)
    prctl: 8 tehlikeli option KILL (PR_SET_DUMPABLE, PR_SET_PTRACER,
           PR_SET_TIMING, PR_SET_MM, PR_SET_TSC, PR_SET_SECUREBITS,
           PR_SET_SYSCALL_USER_DISPATCH, PR_SET_MDWE)
    socket(AF_PACKET), socket(AF_INET, SOCK_RAW),
    socket(AF_INET6, SOCK_RAW)                 ← raw paket engeli

Stage 3 (event loop başı, event_loop.c:1128):
  symlink, symlinkat, link, linkat             ← fs manipulation
  chmod, fchmod, fchmodat, chown, fchown, fchownat,
  fchmodat2                                    ← H-6 bypass engeli
  + H-6 exfil/privilege engelleri:
    mknod, mknodat, modify_ldt, iopl, ioperm, syslog
  + bilinçli istisna: sendto serbest (glibc send() sendto(NULL) kullanır;
    IPC gelince TODO(IPC-SENDTO) ile tekrar değerlendirilecek)
    pkey_mprotect, pkey_alloc, pkey_free       ← W^X bypass engeli
    name_to_handle_at, pidfd_getfd, memfd_secret, vmsplice
    mount_setattr, splice, memfd_create
    + koşullu (kernel header'a bağlı): open_tree_attr, file_setattr,
      statmount, listmount
  + SysV IPC (prosesler arası veri kanalı):
    shmget, shmat, shmctl, msgget, msgsnd, msgrcv, msgctl
  + özel kurallar:
    clone: tamamen KILL (event loop tek thread)
    socket() ALLOWLIST: domain != AF_UNIX → KILL   ← S-1 (13 Kasım 2026)
       Tüm ağ ailelerini (AF_INET, AF_INET6, AF_NETLINK, AF_PACKET,
       AF_XDP, AF_ALG, AF_VSOCK, AF_PPPOX, AF_TIPC, AF_IB, ...) tek
       kuralla kapatır. Upstream seccomp(2) allow-list önerir: deny-list
       her yeni aileyle güncellenmek zorundadır.
       Önceden aile listesiyle kapatılanlar artık ayrı kural gerektirmez.
    mprotect(PROT_EXEC), mmap(PROT_EXEC)       ← W^X: çalışma zamanında
       executable bellek yaratımı KILL (JIT yok, BIND_NOW)

İzinli kalanlar: AF_UNIX socket (Tor control/SOCKS/peer bağlantısı) —
AF_UNIX'un SOCK_STREAM/DGRAM/SEQPACKET tüm tipleri; socketpair(AF_UNIX)
serbest (ayrı syscall, allowlist kuralı socket()'a bakar).
getaddrinfo yalnızca stage 3 öncesi (bootstrap sırasında).

Not: allowlist yalnız stage 3'ten itibaren yürürlüktedir (kullanıcı
kararı 2026-11-13); stage 2 aile kuralları bootstrap penceresinde erken
kapatma için korunur. Test: test_seccomp_stage3 57/57 (14 yeni aile),
test_seccomp_badpatch socket matrisi (allowlist ters çevrilince sapma
görünüyor). `NO_SECCOMP=1` build'inde `src/seccomp.c` derlenmez;
`include/seccomp_policy.h` no-op `seccomp_policy_load()` stub'ı sağlar.
`test_no_seccomp_build.sh` geçici kopyada link + libseccomp yokluğunu
doğrular (K-07/T-01).
```

### 10.3 Arena Bellek Topolojisi

```
┌──────────────────────────────────┐
│ Lower Guard Page (PROT_NONE)     │ ← SIGSEGV (underflow)
├──────────────────────────────────┤
│ Usable Area (RW, bump allocator) │
│  key1          32 byte           │ ← gerçek key
│  [0-3 honeypot] 32 byte/adet     │ ← scatter_honeypots() ile rastgele
│  key2          32 byte           │    yerleştirilmiş sahte key'ler
│  ... (key'ler + handshake/       │
│       session structs)           │
├──────────────────────────────────┤
│ Canary Zone (16 byte)            │ ← arena bütünlük (NOX_CANARY_LEN)
├──────────────────────────────────┤
│ Upper Guard Page (PROT_NONE)     │ ← SIGSEGV (overflow)
└──────────────────────────────────┘
```

Gerçek yerleşim (main.c:1024-1026): her gerçek key alloc'undan ÖNCE
`scatter_honeypots(&state.arena, 0, 3)` çağrılır — 0-3 arası rastgele
adette sahte key (`arena_alloc_canary`, arena.c:426) yerleştirilir.
Böylece key'lerin arena içindeki konumu her çalıştırmada farklıdır ve
saldırgan hangi 32-byte bloğun gerçek key olduğunu tahmin edemez.

Canary kontrolü: `arena_check_canary()` her allocation öncesi çalışır;
`arena_restore()` canary ihlalini tespit eder (P4). Bellek: mmap +
mlock (MAP_LOCKED kaldırıldı — tek gerçek mlock, prefault garantisi zayıf
olduğu için ideal), MADV_DONTFORK + MADV_DONTDUMP, destroy'da sodium_memzero.

Çift-init guard'ı: `arena_init()` zaten başlatılmış bir arena için
`NOX_ERR_STATE` döner; canlı mapping'e, canary'ye veya mlock'lu sayfalara
dokunmaz. Böylece ikinci init yolu eski anahtarları sıfırlayıp yeni bir
mapping kurmaz (fail-closed). `test_arena` 24/24.

---

## 11. Test Kapsamı

### 11.1 Unit Testler (`make test` kapsamı: `tests/test_*.c` süitleri + CET stub + 5 e2e kapısı)

| Test Dosyası | Test Sayısı | Kapsadığı Fonksiyonlar |
|--------------|-------------|------------------------|
| `test_ansi_strip.c` | 19 | ANSI/OSC/DCS strip, C0 filtreleme, K-33 CR/LF/C1/bidi + stdin EOL |
| `test_arena.c` | 24 | arena_init (T-05 çift-init), alloc, canary, destroy |
| `test_attack_chain.c` | 2 | K-23 aktif-peer split-brain + K-33 UI satır/bidi zinciri |
| `test_cet_shstk.c` | 3 (+3 stub) | CET-SS kilidi, fork-CP self-test sonuçları; `NOX_NO_X86_ASM` stub'ı |
| `test_chunk_size.c` | 8 | UTF-8 güvenli chunk noktası |
| `test_crypto.c` | 10 | Argon2id, subkey, salt, identity roundtrip, Ed25519→Curve25519 |
| `test_database.c` | 11 | DB open/close, contacts, wrong key, queue (+rollback tamlığı), history (limit/sıra), peer izolasyonu, summary, sınırlar, adversarial tamper |
| `test_event_frames.c` | 35 | Frame parsing/routing, H2/H3, K-14 CTRL fail-fast, B1 trickle/T2, B2a gerçek-handshake |
| `test_file_transfer.c` | 15 | TX/RX, kota, chunk timeout, T-03 METADATA kısmi yazım, T-04/K-29 sniff, fatal flush, 100-chunk akış/hash |
| `test_frame_queue.c` | 6 | TX kuyruğu sıra/seq, kısmi yazma, fatal teardown |
| `test_frame_queue_edges.c` | 8 | Ring wrap, reserve/commit atomikliği, kısmi yazım, fatal teardown |
| `test_frame_queue_contract.c` | 8 | `arm_tx` fail-closed + EPOLLOUT ilgisi, **zeroize sızıntı kanıtı**, reset'te tx_seq monoton, peer izolasyonu, EINTR stresi |
| `test_c1_text_paths.c` | 10 | TEXT kuyruklama, segmented AEAD sırası, kuyruk dolu/AGAIN, EPOLLOUT liveness |
| `test_frontend.c` | 19 | Dispatch, FE_SYSTEM/FE_ERROR strip, TUI no-op |
| `test_landlock_rights.c` | 41 | Landlock hak maskeleme + F1 RESOLVE_UNIX (openat anchor/nlink) + F3 config/tor_data + ABI kapsam matrisi + ABI≥4 TCP ve ABI≥10 UDP bind/connect/send + ABI≥6 abstract Unix scope `EPERM` + config/downloads fd doğrulaması + başarısız reinit `active=false` + init uyarı/log regresyonları (birim + entegrasyon) |
| `test_landlock_gate.c` | 107 | ABI probe errno sınıflandırması + event loop Landlock kapısı fault-injection (fake ops; kernel gerektirmez) |
| `test_landlock_openat.c` | 14 | `landlock_open_unix_socket_at()` sözleşmesi: tek bileşen ad, `O_PATH`/`O_NOFOLLOW`, `S_ISSOCK`/UID/`nlink`, symlink/hardlink reddi (kernel gerektirmez) |
| `test_landlock_policy.c` | 14 | F5 fail-closed karar matrisi (kernel gerektirmez; Android build'inde de derlenir) |
| `test_log.c` | 1 | Modül log seviyesi |
| `test_mdwe.c` | 3 | MDWE prctl politikası |
| `test_net_cleanup.c` | 9 | Soket/peer temizliği |
| `test_net_io.c` | 28 | Parçalı okuma, EINTR, read/write timeout, slow-loris, EPIPE/SIGPIPE |
| `test_network.c` | 16 | Frame encode/decode, listener, ADD_ONION biçim/sıra, control fd kapatma + torrc sahiplik/generate_torrc/EOF/max-path (F2) |
| `test_noise.c` | 17 | Handshake, transport roundtrip, MAC/AD tamper, spec vectors |
| `test_onion_bind.c` | 13 | Onion↔static key claim üret/doğrula (H-1/H-2) |
| `test_onion_derive.c` | 7 | Onion seed determinizmi, expanded key format |
| `test_pin.c` | 12 | PIN validation (min/max/null/control/UTF-8) |
| `test_seccomp_stage1.c` | 15 | Stage 1 kural seti |
| `test_seccomp_stage2.c` | 41 | Stage 2 kural seti + clone/prctl özel kuralları |
| `test_seccomp_stage3.c` | 57 | AF_INET/INET6, clone, DNS, W^X, AF_NETLINK + **S-1 allowlist: 14 aile (AF_PPPOX, TIPC, IB, MCTP, RXRPC, LLC, IRDA, ISDN, SNA, PHONET, X25, DECnet, BRIDGE, ASH) + AF_UNIX tip varyantları** |
| `test_sm_cleanup.c` | 15 | Durum makinesi cleanup yolları |
| `test_state_machine_matrix.c` | 8 | Durum/olay matrisi ve geçiş sınırları |
| `test_socks_peer.c` | 4 | SOCKS `SO_PEERCRED` doğrulaması + onion erken doğrulama |
| `test_stdin.c` | 16 | Komut ayrıştırma, segmentasyon |
| `test_time_expiry.c` | 6 | Zaman aşımı predikatları |
| `test_tofu_epoch.c` | 11 | TOFU epoch/anahtar değişimi, bekleyen-peer'a karar bağlama, çoklu-pending'de kararsızlık |
| `test_tor_peer.c` | 9 | Tor control `SO_PEERCRED` doğrulaması + `wait_for_control_socket` fd devri/sızıntı yolları |
| `test_tor_spawn_live.c` | 1 | Canlı `tor_spawn`: probe fd devri + peer re-verify + `AUTHENTICATE` (tor yoksa SKIP) |
| `test_tx_order.c` | 3 | FILE/TEXT/METADATA wire sırası / nonce sırası |
| `test_wire_hardening.c` | 9 | Wire format sertleştirmesi |

Ortak test altyapısı: `tests/test_common.h` assert/runner makrolarını;
`tests/test_support.h` proje bağımsız yardımcıları (`nox_test_ts_of`,
`nox_test_read_exact`, `nox_test_seccomp_run`); `tests/test_protocol_support.h`
Noise/frame/fixture yardımcılarını (`nox_test_init_cipher_session`,
`nox_test_read_frame`, `nox_test_make_split_pair`, `nox_test_fixture_reset`,
`nox_test_frame_fixture_teardown`) sağlar. Tümü `static inline`'dır; her test
tek çeviri birimi olarak derlendiği için Makefile'da ek nesne kuralı yoktur.
Böylece `make_split_pair`, `read_exact`, `read_frame`, `init_cipher_session`,
`ts_of`, seccomp `run_test`, frame-queue `fixture_teardown` ve `fixture_reset`
kopyaları tek tanıma indirilmiştir. `test_frame_queue_edges` içindeki kopya
test adı `test_fatal_write_teardown_multi_frame` olarak ayrıştırılmıştır;
`test_frame_queue_contract.c` farklı teardown semantiği nedeniyle yerel
kalır.

Ayrıca: `test_onion_derive.sh` — onion e2e: determinizm + canlı Tor
`ADD_ONION` ServiceID eşleşmesi (`make test` sonunda koşar).
`test_tor_detach.sh` — F2 canlı control-spec testi: `Flags=Detach`
kalıcılığı, yanlış sıra reddi, `TAKEOWNERSHIP`/`DROPOWNERSHIP` ve
`__OwningControllerProcess` (owning testi `make test-tor-owning`).
`test_no_seccomp_build.sh` — K-07/T-01: kaynağı geçici dizine kopyalayıp
gerçek `make NO_SECCOMP=1` build'ini koşar; link başarısı, libseccomp
yokluğu ve `seccomp_policy_load` sembolünün çözülmesi doğrulanır.
`test_landlock_old_header.sh` — sahte `linux/landlock.h` matrisi:
`h513/h601/h62` (pre-6.7) debug (`-DDEBUG`) `#warning` ile geçer,
release (`-DNDEBUG`) beklenen `#error` ile durur, Android/
`NOX_NO_LANDLOCK` profili ağ kapısından etkilenmez; `h67/h611` debug +
release + Android `-Werror` ile uyarısız derlenir, FS/scope fallback
sabitleri ve 24-byte `nox_ll_ruleset_attr` probe'u doğrulanır.
`test_seccomp.c` (make seccomp-test) — tüm seccomp kural dizisinin
canlı testi (LSan kapalı, seccomp ptrace ile uyumsuz olduğundan).

**`make test` içinde bilinen kırmızı yok.** `tests/red/test_open_attack_chain.c`
bilerek ayrı tutulur: K-26 + T-15 açık saldırgan zinciri (ghost modda RX
yazımı, onaysız kabul, timeout sonrası geç chunk ile diriltme).
`make test-open-chain` exit 1 verir; `make test` yeşil kalır. Açıklar
kapanınca test normal suite'e taşınır. C2 ile METADATA ve FILE chunk'ları
ortak TX kuyruğuna alındı; `test_file_transfer` 15/15 (T-04/K-29 dahil),
`test_tx_order` 3/3, B1 trickle ve B2a gerçek-handshake testleriyle
`test_event_frames` 35/35; K-23 + K-33 zinciri `test_attack_chain` 2/2
ve tam `make test` exit 0. K-28/T-03, K-29/T-04, K-23, K-33, HF-1/B1 ve
B2a kapandı; B2b (iki ayrı süreç + Tor) kullanıcı kararıyla ertelendi
(ayrı izleme kalemi).

`test_seccomp_stage3` 57/57 — `sendto` bilinçli istisna (glibc `send()`
uyumu; `TODO(IPC-SENDTO)`).

`make test` bu nedenle exit 0 döner; kapsam: `tests/test_*.c` süitleri
(legacy `test_seccomp.c` hariç) + `test_cet_shstk_no_x86_asm` stub ikilisi
+ 5 e2e kapısı (detay: §11.4 / `docs/BUILD.md`).

### 11.2 Formal Doğrulama (CBMC + ESBMC + ProVerif) — ESKİ / GEÇERSİZ

> **Durum: ESKİ / GEÇERSİZ (2026-11-16 itibarıyla).** Aşağıdaki
> "VERIFICATION SUCCESSFUL" sonuçları tarihseldir ve **güncel kaynak
> kodu doğrulamaz**. Sekiz harness'ın beşi üretim kaynağını derlemez
> (`cbmc_crypto`, `cbmc_stdin`, `cbmc_noise_easy`,
> `cbmc_sanitize_filename`, `cbmc_validate_onion`); bunlar kopya veya
> indirgenmiş model doğrular. `cbmc_stdin` C1/C2 öncesi API'ye aittir;
> `cbmc_crypto` üretimden zayıf Argon2 parametreleri ve eksik zeroize
> yolları kullanır. `cbmc_sanitize_filename` ile `cbmc_validate_onion`
> `formal-verify.sh`'e bağlı değildir; tablodaki `sanitize_filename.c`
> ve `validate_onion.c` adlı kaynak dosyalar mevcut değildir. Formal
> doğrulama CI'da çalışmaz. Güncel hüküm ve gerekçe:
> `docs-priv/KONSOLIDE-BULGULAR.md` §22.

| Kaynak | CBMC/ESBMC | Durum |
|--------|-----------|-------|
| `arena.c` (cbmc_arena.c) | ✅ | VERIFICATION SUCCESSFUL |
| `crypto.c` (cbmc_crypto.c) | ✅ | VERIFICATION SUCCESSFUL |
| `log.c` (cbmc_log.c) | ✅ | VERIFICATION SUCCESSFUL |
| `noise.c` easy (cbmc_noise_easy.c) | ✅ | VERIFICATION SUCCESSFUL |
| `sanitize_filename.c` (cbmc_sanitize_filename.c) | ✅ | VERIFICATION SUCCESSFUL |
| `state_machine.c` (cbmc_state_machine.c) | ✅ | VERIFICATION SUCCESSFUL |
| `stdin_handler.c` (cbmc_stdin.c) | ✅ | VERIFICATION SUCCESSFUL |
| `validate_onion.c` (cbmc_validate_onion.c) | ✅ | VERIFICATION SUCCESSFUL |
| Noise XX protokolü (tests/proverif/) | ProVerif | XX.noise.active.pv, XX.noise.passive.pv |


### 11.3 Fuzz Testler

| Fuzz Hedefi | Dosya | Kapsadığı |
|-------------|-------|-----------|
| `fuzz_frame_decode` | `fuzz/fuzz_frame_decode.c` | frame_header_decode |
| `fuzz_sanitize` | `fuzz/fuzz_sanitize.c` | sanitize_filename |
| `fuzz_arena` | `fuzz/fuzz_arena.c` | arena_alloc |
| `fuzz_stdin` | `fuzz/fuzz_stdin.c` | process_line |
| `fuzz_file_transfer` | `fuzz/fuzz_file_transfer.c` | file_transfer_handle_rx |
| `fuzz_stdin_events` | `fuzz/fuzz_stdin_events.c` | process_stdin_events |
| `fuzz_ctrl` | `fuzz/fuzz_ctrl.c` | tor_control |
| `fuzz_socks5` | `fuzz/fuzz_socks5.c` | socks5_connect |
| `fuzz_handshake` | `fuzz/fuzz_handshake.c` | handshake_read |
| `fuzz_onion_bind` | `fuzz/fuzz_onion_bind.c` | crypto_onion_pubkey / crypto_onion_verify (claim parse) |
| `fuzz_noise` | `fuzz/fuzz_noise.c` | Noise transport — **dosya mevcut, Makefile `fuzz` hedefinde değil** |
| Differential | `tests/fuzz_noise_differential.c` | Noise-c referans kütüphane ile differential testing |
| Noise\* spike (ops.) | `tests/noise_star_handshake_spike.c` | HACL\* ikinci oracle `make noise-star-spike` (zorunlu kapı değil) |

**Son koşu (2026-11-13):** 10/10 fuzz hedefi
`make fuzz FUZZ_CC=/usr/bin/afl-clang-fast` ile derlendi. Kısa gerçek AFL++
kampanyaları `fuzz_ctrl` 120 sn, `fuzz_stdin` 120 sn ve `fuzz_handshake`
100 sn → **0 crash / 0 timeout**. `make differential` **1.596.243 pass /
0 fail**. İki bayat harness bu koşuda güncellendi: `fuzz_handshake.c`
6-arg `handshake_read`, `fuzz_stdin_events.c` kaldırılan `socks_port` alanı.

### 11.4 Çalıştırma

```bash
# Unit testler
make test                    # test_*.c süitleri + CET stub + 5 e2e — exit 0, ASan+UBSan
                             # (kırmızı yok; C2/T-03/T-04/K-23/K-33/K-07-T-01/B1/B2a kapandı)
make seccomp-test            # Seccomp canlı kural testi

# Tek süit
./tests/test_net_io          # örn. ağ G/Ç sertleştirmesi (28/28)

# Formal doğrulama — UYARI: hedefler güncel kodu doğrulamaz; bkz. §11.2.
./tests/formal-verify.sh     # Tümü (CBMC + ESBMC; ESBMC_BIN otomatik bulunur)
ESBMC_BIN=/path/to/esbmc ./tests/formal-verify.sh stdin  # açık ESBMC seçimi
./tests/formal-verify.sh arena    # Sadece arena (yalnızca CBMC)
./tests/formal-verify.sh sm       # Sadece state machine

# ProVerif
# tests/proverif/XX.noise.active.pv ve XX.noise.passive.pv

# Fuzz testler
make fuzz                    # Tüm fuzz hedefleri
make fuzz FUZZ_CC=/usr/bin/afl-clang-fast  # AFL++ clang instrumentasyonu
```

---

## 12. Dosya Haritası

```
noxtor-cli/
├── include/
│   ├── arena.h              # Arena API
│   ├── asm_utils.h          # strub/asembly yardımcıları
│   ├── cet_shstk.h          # CET-SS kilidi + self-test API
│   ├── common.h             # Sabitler, hata kodları
│   ├── crypto.h             # Kripto API
│   ├── database.h           # DB API
│   ├── event_loop.h         # Event loop API
│   ├── file_transfer.h      # Dosya transfer API
│   ├── frame_queue.h        # C1 TX frame kuyruğu API
│   ├── landlock_sandbox.h   # Landlock API
│   ├── linenoise.h           # linenoise secure fork API
│   ├── network.h            # Network API + frame sabitleri
│   ├── noise.h              # Noise API
│   ├── seccomp_policy.h     # Seccomp API
│   ├── state_machine.h      # State machine API
│   ├── stdin_handler.h      # Stdin handler API
│   ├── termbox2.h           # Header-only TUI kütüphanesi
│   ├── tui.h                # TUI API
│   ├── types.h              # app_state, enum'lar
│   ├── frontend.h           # Ortak frontend API (dispatch, fe_event)
│   ├── fe_ansi.h            # ANSI backend ops
│   └── fe_tui.h             # TUI backend ops
├── src/
│   ├── arena.c              # mmap + guard pages + canary
│   ├── cet_shstk.c          # CET-SS shadow stack kilidi + self-test
│   ├── crypto.c             # Argon2id + Ed25519 + Curve25519
│   ├── database.c           # SQLite + encryption
│   ├── event_loop.c         # epoll + frame processing
│   ├── file_transfer.c      # BLAKE2b + streaming
│   ├── frame_queue.c        # C1 sıralı TX frame kuyruğu
│   ├── landlock_sandbox.c   # Landlock LSM
│   ├── linenoise.c           # secure fork — satır düzenleme (sodium alloc)
│   ├── log.c                # Module-based logging
│   ├── main.c               # Entry point + key derivation
│   ├── network.c            # Tor + SOCKS5 + frame codec
│   ├── noise.c              # Noise XX protocol
│   ├── seccomp.c            # 3-stage seccomp
│   ├── state_machine.c      # 8 states, 18 events, 48 transitions
│   ├── stdin_handler.c      # Command processing
│   ├── tui.c                # termbox2 TUI
│   ├── frontend.c           # Ortak frontend katmanı (dispatch)
│   ├── fe_ansi.c            # Atomic ANSI backend
│   └── fe_tui.c             # TUI backend
├── tests/
│   ├── cbmc_arena.c         # CBMC harness (arena)
│   ├── cbmc_crypto.c        # CBMC harness (crypto)
│   ├── cbmc_log.c           # CBMC harness (log)
│   ├── cbmc_noise_easy.c    # CBMC harness (noise)
│   ├── cbmc_sanitize_filename.c # CBMC harness (sanitize)
│   ├── cbmc_state_machine.c # CBMC harness (state machine)
│   ├── cbmc_stdin.c         # CBMC harness (stdin)
│   ├── cbmc_validate_onion.c # CBMC harness (onion validation)
│   ├── fuzz_noise_differential.c         # Noise-c differential
│   ├── differential-gate.sh              # differential kapısı + kanıt kaydı
│   ├── noise_star_handshake_spike.c      # HACL* Noise* spike (opsiyonel)
│   ├── formal-verify.sh     # Dual formal verification script
│   ├── proverif/            # ProVerif modeli (XX.noise.active.pv, ...)
│   ├── test_ansi_strip.c    # ANSI/C0 + K-33 CR/LF/C1/bidi (19)
│   ├── test_attack_chain.c  # K-23 + K-33 saldırgan zinciri (2)
│   ├── red/test_open_attack_chain.c # K-26 + T-15 açık zinciri (bilerek kırmızı)
│   ├── test_arena.c         # Arena unit tests (24; T-05 çift-init)
│   ├── test_cet_shstk.c     # CET-SS kilidi + self-test (3; +3 stub)
│   ├── test_chunk_size.c    # UTF-8 chunk noktası (8)
│   ├── test_crypto.c        # Crypto unit tests (10)
│   ├── test_database.c      # Database unit tests (11)
│   ├── test_event_frames.c  # Frame/H2/H3/K-14 + B1 trickle + B2a (35)
│   ├── test_file_transfer.c # Dosya transferi + T-03/T-04/fatal flush (15)
│   ├── test_frame_queue.c   # C1 TX kuyruğu (6)
│   ├── test_frame_queue_edges.c # C1 ring/atomiklik/kısmi yazım (8)
│   ├── test_frame_queue_contract.c # C1 sözleşme/arm_tx/zeroize (8)
│   ├── test_c1_text_paths.c # C1 TEXT/kuyruk/EPOLLOUT (10)
│   ├── test_frontend.c      # Frontend dispatch + T-02 strip (19)
│   ├── test_landlock_openat.c   # openat socks sözleşmesi (14)
│   ├── test_landlock_rights.c # Landlock rights + F1/F3 + abstract scope + fd/active + TCP/UDP + log (41)
│   ├── test_landlock_policy.c # F5 fail-closed matrisi (14)
│   ├── test_landlock_gate.c   # ABI errno + event loop kapısı (107)
│   ├── test_log.c           # Log seviyesi (1)
│   ├── test_mdwe.c          # MDWE politikası (3)
│   ├── test_net_cleanup.c   # Soket/peer temizliği (9)
│   ├── test_net_io.c        # Ağ G/Ç timeout/EINTR/EPIPE (28)
│   ├── test_network.c       # Network unit tests (16)
│   ├── test_noise.c         # Noise unit tests (17)
│   ├── test_onion_bind.c    # Onion↔static key claim (13)
│   ├── test_onion_derive.c  # Onion türetme unit tests (7)
│   ├── test_no_seccomp_build.sh # NO_SECCOMP=1 build (K-07/T-01)
│   ├── test_landlock_old_header.sh # eski header matrisi (h513/h601/h62/h67/h611)
│   ├── test_onion_derive.sh # Onion e2e (determinizm + canlı Tor ADD_ONION)
│   ├── test_pin.c           # PIN unit tests (12)
│   ├── test_protocol_support.h # Ortak Noise/frame/fixture helper'ları
│   ├── test_seccomp.c       # Seccomp live tests (make seccomp-test)
│   ├── test_seccomp_stage1.c # Stage 1 (15)
│   ├── test_seccomp_stage2.c # Stage 2 (41)
│   ├── test_seccomp_stage3.c # Stage 3 (57)
│   ├── test_sm_cleanup.c    # Durum makinesi cleanup (15)
│   ├── test_socks_peer.c    # SOCKS SO_PEERCRED + onion erken doğrulama (4)
│   ├── test_stdin.c         # Komut/segmentasyon (16)
│   ├── test_support.h       # Ortak saf test helper'ları (static inline)
│   ├── test_time_expiry.c   # Zaman aşımı (6)
│   ├── test_tofu_epoch.c    # TOFU epoch (11)
│   ├── test_tor_peer.c      # Tor control SO_PEERCRED + wait fd devri (9)
│   ├── test_tor_spawn_live.c # Canlı tor_spawn e2e (tor yoksa SKIP) (1)
│   ├── test_tx_order.c      # FILE/TEXT/METADATA TX sırası (3)
│   └── test_wire_hardening.c # Wire format sertleştirme (9)
├── fuzz/
│   ├── fuzz_arena.c
│   ├── fuzz_ctrl.c
│   ├── fuzz_file_transfer.c
│   ├── fuzz_frame_decode.c
│   ├── fuzz_handshake.c
│   ├── fuzz_noise.c     # (Makefile fuzz hedefinde değil)
│   ├── fuzz_onion_bind.c
│   ├── fuzz_sanitize.c
│   ├── fuzz_socks5.c
│   ├── fuzz_stdin.c
│   ├── fuzz_stdin_events.c
│   ├── corpus/
│   └── findings*/
│
├── .github/workflows/      # codeql.yml + differential.yml (CodeQL + noise differential CI)
├── scripts/                # build-noise-star.sh (HACL* spike kurulumu)
├── LICENSE                 # GPL-3.0
├── Makefile
├── README.md
└── noxtor-cli              # Binary
```

---

## 13. RX Fonksiyon Ağacı (5 seviye, proje fonksiyonları — gerçek dış saldırı yüzeyi)

> Satır numaraları bilerek yer almıyor: fonksiyon adları ve dosya bölümleri
> sabittir, satırlar kayar. İsimler güncel koda göre doğrulanmıştır
> (son tazeleme: 2026-12-18).

```
RX §3 — event_loop() → peer_fd EPOLLIN
└─ process_peer_frames() (while recv_pos ≥13, payload kopya sodium_malloc)
   ├─ frame_header_decode() → NOX_ERROR → nox_log_impl
   │  └─ be32 magic=0xDEADC0DE/type 1-4/len≤4112 — leaf
   ├─ CTRL (0x04) → handshake_read() → (msg_index<3) handshake_write() → write_msg0/1/2 → frame_header_encode → writev()
   │  │  └─ msg_index≥3 → peer_onion payload → validate_onion_address → db_get_contact → hash_onion → sodium_memcmp (sabit zamanlı)
   │  │     ├─ bilinen peer, key eşleşti → handshake_split → symmetric_split → sodium_malloc(session) → EV_SESSION_READY → ST_ACTIVE → peer_onion set
   │  │     ├─ bilinen peer, key değişmiş → tofu_pending=true → EV_HANDSHAKE_DONE → ST_TOFU_PENDING → action_tofu_prompt (MITM uyarısı + fingerprint)
   │  │     └─ bilinmeyen peer → tofu_pending=true → EV_HANDSHAKE_DONE → ST_TOFU_PENDING → action_tofu_prompt
   │  │        └─ TOFU kararı (stdin y/n) → EV_TOFU_ACCEPTED → action_tofu_accept → db_add_contact → sodium_malloc(session) → handshake_split → ST_ACTIVE
   │  │                                └─ EV_TOFU_REJECTED → action_cleanup → ST_IDLE
   │  ├─ read_msg0 → symmetric_mix_hash → crypto_generichash_blake2b_* (sodium, leaf)
   │  │                 └─ symmetric_decrypt_and_hash → cipher_decrypt → encode_nonce
    │  ├─ read_msg1 → symmetric_mix_hash(re) → noise_dh(e,re) → symmetric_mix_key(ee) → hkdf_blake2b → noise_hmac_blake2b_64
   │  │                 → symmetric_decrypt_and_hash(s) → noise_dh(e,rs) → symmetric_mix_key(es) → symmetric_decrypt_and_hash(payload)
   │  ├─ read_msg2 → symmetric_decrypt_and_hash(s) → noise_dh(e,rs) → symmetric_mix_key(se) → symmetric_decrypt_and_hash(payload)
   │  └─ handshake_split → symmetric_split → hkdf→hmac (sodium)
   ├─ TEXT (0x01) → seq≠rx_seq → sm_dispatch[EV_SEQ_MISMATCH]
   │                 └─ noise_decrypt() → cipher_decrypt → encode_nonce → crypto_aead_chacha20poly1305_ietf_decrypt (sodium)
   │                    └─ ui_print_incoming() → frontend_emit (dispatch) →
   │                       ├─ fe_tui_ops (TUI) → tui_chat_append → tui_chat_append_colored → tui_refresh_all → tui_draw_sidebar/chat/input
   │                       └─ fe_ansi_ops (ANSI) → atomic_message → ui_strip_ansi (CSI/OSC/DCS leaf) →
   │                          print_timestamp_short → calc_current_input_lines → redraw_input
   └─ FILE (0x02) → file_transfer_handle_rx()
      ├─ sanitize_filename (strrchr/memmove/whitelist, leaf)
      ├─ open_recv_file → verify_downloads_dir_fd (fstat/S_ISLNK/getuid/0777==0700 strict — dizin; dosya için db:077==0→fchmod 0600) → openat(O_EXCL|O_NOFOLLOW)
      ├─ write_to_file (write EINTR loop, leaf)
      ├─ crypto_generichash_init/update/final (sodium, BLAKE2b) + fsync/fstatvfs
      └─ sm_dispatch EV_FILE_RX_START/DONE + ui_print_error/system/progress → render [fe_ansi.c]

Not: sodium/libc (malloc, poll, read, sodium_malloc, crypto_aead_*) leaf olarak filtrelendi; ağaç sadece proje tanımlı fonksiyonları gösterir. Derinlik 5 tam, dış saldırı yüzeyi peel → decode → decrypt → UI/file tek çizgi.
```

---

