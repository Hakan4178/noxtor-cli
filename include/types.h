/* SPDX-License-Identifier: GPL-3.0-or-later
 * types.h — noxtor-cli temel veri yapıları
 *
 * Tüm struct tanımları burada. Implementasyon detayı yok.
 * Sıralama: önce bağımsız tipler, sonra bağımlı olanlar.
 */

#ifndef PARANOID_TYPES_H
#define PARANOID_TYPES_H

#include "common.h"
#include "state_machine.h"
#include "linenoise.h"
#include <sodium.h>
#include <signal.h>
#include <stdatomic.h>
#include <time.h>

/* ================================================================
 * SECURE ARENA — Güvenli bellek havuzu
 *
 * Key materyali mmap + ayrı mlock() tabanlı arenada tutulur
 * (MAP_LOCKED kullanılmaz).
 * 64 KB RLIMIT_MEMLOCK sınırına uygun.
 * 16-byte aligned bump allocator (libsodium SIMD uyumu).
 *
 * H-5: Tek thread tasarımı. Multi-thread kullanımı için mutex veya
 * thread-local arena gereklidir. offset atomik değildir.
 * ================================================================ */
struct secure_arena {
    void    *base;          /* mmap ile ayrılan bölge başlangıcı       */
    size_t   total_size;    /* guard page'ler dahil toplam boyut       */
    size_t   usable_size;   /* kullanılabilir alan (guard page'siz)    */
    size_t   offset;        /* sonraki alloc pozisyonu (bump)          */
    size_t   page_size;     /* sistem sayfa boyutu (cache)             */
    nox_hardbool_t fork_safe;     /* hardened: MADV_DONTFORK durumu    */
    nox_hardbool_t dump_safe;     /* hardened: MADV_DONTDUMP durumu    */
    nox_hardbool_t locked;        /* hardened: MAP_LOCKED / mlock durumu */
    uint8_t  canary[NOX_CANARY_LEN]; /* taşma tespiti için            */
};
NOX_STATIC_ASSERT(sizeof(struct secure_arena) % 16 == 0, "arena SIMD align");
NOX_STATIC_ASSERT(NOX_CANARY_LEN == 16, "canary 16");

/* ================================================================
 * MESAJ FRAMING
 *
 * Length-prefixed, tip alanı olan basit frame yapısı.
 * Network byte order (big-endian) ile gönderilir.
 * ================================================================ */
enum msg_type {
    NOX_MSG_TEXT  = 1,   /* metin mesajı        */
    NOX_MSG_FILE  = 2,   /* dosya chunk'ı       */
    NOX_MSG_ACK   = 3,   /* alındı onayı        */
    NOX_MSG_CTRL  = 4,   /* kontrol mesajı      */
};

struct __attribute__((packed)) frame_header {
    uint32_t magic;         /* NOX_FRAME_MAGIC = 0xDEADC0DE         */
    uint8_t  type;          /* enum msg_type                        */
    uint32_t seq;           /* sıra numarası                        */
    uint32_t len;           /* payload uzunluğu (şifreli, MAC dahil)*/
};

/* Wire format: 4+1+4+4 = 13 byte — padding yok, nonce Noise CipherState'te */
NOX_STATIC_ASSERT(sizeof(struct frame_header) == 13,
                  "frame_header wire format boyutu 13 byte olmali");

/* ================================================================
 * MESAJ DURUMU — SQLite kuyruk state machine
 * ================================================================ */
enum msg_state {
    NOX_STATE_QUEUED   = 0,  /* kuyruğa eklendi, gönderilmedi       */
    NOX_STATE_SENDING  = 1,  /* gönderiliyor                        */
    NOX_STATE_ACKED    = 2,  /* karşı taraf onayladı                */
    NOX_STATE_FAILED   = 3,  /* gönderim başarısız — retry bekliyor */
};

/* ================================================================
 * KİŞİ REHBERİ — TOFU modeli
 *
 * FKurulumda noise_key kaydedilir.
 * Sonraki bağlantılarda değişmişse MITM uyarısı.
 * ================================================================ */
struct contact {
    char     name[NOX_CONTACT_NAME_LEN + 1]; /* kullanıcı verdiği isim (null-terminated) */
    char     onion[NOX_ONION_LEN];        /* .onion adresi           */
    uint8_t  noise_key[NOX_KEY_LEN];      /* static public key       */
    nox_hardbool_t verified;              /* hardened: fingerprint onaylandı mı */
};

/* ================================================================
 * NOISE XX — Cipher State (handshake sonrası transport)
 * ================================================================ */
struct noise_cipher_state {
    uint8_t  k[NOX_KEY_LEN];   /* şifreleme anahtarı              */
    _Atomic uint64_t n;        /* nonce counter — monoton artan   */
    nox_hardbool_t has_key;     /* hardened: key set edilmiş mi    */
};

/* ================================================================
 * NOISE XX — Symmetric State (handshake sırasında)
 * ================================================================ */
struct noise_symmetric_state {
    uint8_t  ck[64];           /* chaining key                    */
    uint8_t  h[64];            /* handshake hash                  */
    struct noise_cipher_state cs;
};

/* ================================================================
 * NOISE XX — Handshake State
 *
 * XX pattern: → e / ← e, ee, s, es / → s, se
 * Ephemeral key'ler kullanıldıktan sonra derhal silinir.
 * ================================================================ */
struct noise_handshake {
    struct noise_symmetric_state ss;
    uint8_t  s[NOX_KEY_LEN];       /* local static private key    */
    uint8_t  s_pub[NOX_KEY_LEN];   /* local static public key     */
    uint8_t  e[NOX_KEY_LEN];       /* local ephemeral private key */
    uint8_t  e_pub[NOX_KEY_LEN];   /* local ephemeral public key  */
    uint8_t  rs[NOX_KEY_LEN];      /* remote static public key    */
    uint8_t  re[NOX_KEY_LEN];      /* remote ephemeral public key */
    nox_hardbool_t initiator;       /* hardened: XX role */
    int      msg_index;             /* 0, 1, 2 — hangi adımdayız  */
    nox_hardbool_t split_done;       /* hardened: true → handshake_split yapıldı, tekrar yasak */
    nox_hardbool_t failed;           /* hardened: true → önceki read/write fail, artık split yok */
};
NOX_STATIC_ASSERT(sizeof(struct noise_handshake) % 8 == 0, "handshake align 8");
NOX_STATIC_ASSERT(offsetof(struct noise_handshake, split_done) < sizeof(struct noise_handshake), "split_done in bounds");

/* ================================================================
 * NOISE XX — Session (handshake tamamlandıktan sonra)
 * ================================================================ */
struct noise_session {
    struct noise_cipher_state tx;   /* gönderme yönü               */
    struct noise_cipher_state rx;   /* alma yönü                   */
    uint8_t  remote_static[NOX_KEY_LEN]; /* doğrulanmış peer key   */
};

/* ================================================================
 * PLUGGABLE TRANSPORT & ASENKRON DOSYA DURUMLARI (Faz 6.2)
 * ================================================================ */
enum tor_transport_type {
    TRANSPORT_DIRECT = 0,
    TRANSPORT_SNOWFLAKE,
    TRANSPORT_OBFS4
};

/* CRIT-1: tek frame (header + max payload + MAC) için güvenli kapasite */
#define TX_BUF_CAPACITY (13 + 4096 + NOX_MAC_LEN)

/* Recv buffer kapasitesi — frame header (13) + max payload (4096 + MAC) */
#define RECV_BUF_CAPACITY (13U + 4096U + NOX_MAC_LEN)

/* noise.c output asla frame buffer'ı aşmamalı */
NOX_STATIC_ASSERT(NOX_MAX_MSG_LEN + NOX_MAC_LEN <= 4096U + NOX_MAC_LEN,
                  "NOISE_MAX_PAYLOAD_LEN frame kapasitesini asamaz");

struct file_rx_state {
    nox_hardbool_t active;
    int      fd;                  /* hedef dosya tanımlayıcısı */
    char     filename[256];       /* dezenfekte edilmiş dosya adı */
    uint64_t expected_size;
    uint64_t received_bytes;
    uint8_t  expected_hash[32];   /* 256-bit BLAKE2b */
    crypto_generichash_state hash_state;
    struct timespec last_chunk_ts; /* son chunk — CLOCK_MONOTONIC (A FIX:
                                    * duvar saati değil; suspend/resume veya
                                    * NTP adımı aktif transferi öldürmemeli) */

    /* B-1 FIX: unlinkat için gerçek dosya adı */
    char     local_name[300];
};

struct file_tx_state {
    nox_hardbool_t active;
    int      fd;                  /* kaynak dosya tanımlayıcısı */
    char     filename[256];       /* sadece dezenfekte dosya adı */
    uint64_t total_size;
    uint64_t sent_bytes;
    uint8_t  hash[32];            /* önceden hesaplanan BLAKE2b */
    
    /* D-1 FIX: önceden ayrılmış şifresiz tampon (stack yerine heap) */
    uint8_t *plain_buf;

    /* C2: frame'ler doğrudan ortak TX kuyruğuna commit edilir; bu struct
     * yalnız kaynak dosya ve ilerleme sayaçlarını tutar. sent_bytes
     * commit anında artar (sokete yazılmayı beklemez). */
};

/* ================================================================
 * C1: TX FRAME KUYRUĞU — şifrelenmiş wire frame'ler
 *
 * Nonce sırası = şifreleme sırası = soket yazma sırası invariant'ı.
 * Slotlar tam bir frame tutar: [13-byte header][ciphertext].
 * Kuyruk doluysa şifreleme YAPILMAZ (nonce tüketilmez); frame atlanmaz.
 * ================================================================ */
#define FRAME_QUEUE_SLOTS 4U

struct frame_queue_slot {
    uint8_t  buf[TX_BUF_CAPACITY];
    uint16_t len;                 /* toplam frame uzunluğu */
    uint16_t off;                 /* yazılan byte sayısı   */
};

struct frame_queue {
    struct frame_queue_slot slots[FRAME_QUEUE_SLOTS];
    uint8_t head;                 /* ilk dolu slot         */
    uint8_t tail;                 /* ilk boş slot          */
    uint8_t count;                /* dolu slot sayısı      */
};

NOX_STATIC_ASSERT(TX_BUF_CAPACITY <= UINT16_MAX,
                  "TX_BUF_CAPACITY frame_queue len alanina sigmali");

/* ================================================================
 * PEER OTURUMU — Tek bir peer bağlantısının tüm durumu
 *
 * Faz 6.3: Tek onion modeli ile çoklu peer desteği.
 * Her peer Noise handshake ile tanımlanır, ayrı onion gerekmez.
 * ================================================================ */
#define NOX_MAX_PEERS 16U

struct peer_session {
    /* ── Kimlik ── */
    char     peer_onion[NOX_ONION_LEN + 1];       /* karşı tarafın adresi       */
    char     name[NOX_CONTACT_NAME_LEN + 1];      /* rehber ismi               */

    /* ── Bağlantı ── */
    int      fd;                                   /* TCP soket veya -1         */

    /* ── Kriptografi ── */
    struct noise_session *session;                 /* sodium_malloc veya NULL */
    struct noise_handshake *hs;                    /* aktif handshake veya NULL */
    struct timespec handshake_start;

    /* ── Sıra numaraları ── */
    uint32_t tx_seq;
    uint32_t rx_seq;
    nox_hardbool_t queue_flushed;

    /* ── Durum ── */
    peer_state_t state;
    char     connect_target[NOX_ONION_LEN + 1];

    /* ── TOFU ── */
    nox_hardbool_t tofu_pending;
    int      tofu_peer_fd;
    uint8_t  tofu_new_key[NOX_KEY_LEN];
    char     tofu_onion[NOX_ONION_LEN + 1];
    char     tofu_name[NOX_CONTACT_NAME_LEN + 1];
    struct   timespec tofu_start;
    nox_hardbool_t tofu_was_zero_key; /* hardened: ilk anahtar bağlaması mı? */
    uint64_t tofu_epoch; /* C2: bu TOFU örneğinin epoch'u (prompt'ta atanır) */

    /* ── H-1/H-2: queue flush sadece doğrulanmış peer için ── */
    nox_hardbool_t peer_verified; /* hardened: true = SESSION_READY */

    /* ── Recv buffer ── */
    uint8_t  recv_buf[RECV_BUF_CAPACITY];
    size_t   recv_pos;

    /* ── B1: yarım frame trickle deadline ──
     * Geçerli frame'in ilk baytının geldiği an (CLOCK_MONOTONIC).
     * recv() her veri getirdiğinde DEĞİL, yalnız yeni frame başlarken
     * tazelenir; böylece last_active tazelemesi trickle deadline'ını
     * maskelemez. Frame sınırında kalan baytlar için yeniden başlar. */
    struct timespec frame_start;

    /* ── H2/H3: RX plaintext çalışma tamponu ──
     * Tek sahibi peer'dir; tek serbest noktası action_cleanup'tır.
     * TEXT ve FILE aynı tamponu kullanır. Kural: kullan → sıfırla →
     * dispatch (dispatch action_cleanup'ı tetikleyebilir).
     * Boyut: NOX_MAX_MSG_LEN + 1 (NUL için). Lazy sodium_malloc. */
    uint8_t *rx_pt_buf;

    /* ── M-2 FIX: idle timeout için son aktivite ── */
    struct timespec last_active;

    /* ── Dosya transfer ── */
    struct file_rx_state rx_file;
    struct file_tx_state tx_file;

    /* ── C1/C2: şifrelenmiş TX frame kuyruğu ──
     * METADATA, FILE chunk'ları ve TEXT aynı kuyruğu paylaşır. Sıra
     * tek invariant'tır: encrypt → commit → socket write. */
    struct frame_queue tx_frames;

    /* DB kuyruğu AGAIN ile durduysa, TX kuyruğu boşalınca aynı
     * oturumda devam etmek için işaret. */
    nox_hardbool_t db_retry_pending;

    /* ── Okunmamış mesaj sayacı ── */
    uint32_t unread_count;
};

/* ================================================================
 * UYGULAMA ANA DURUMU — app_state
 *
 * Tek global struct. Tüm modüller buna pointer alır.
 * Key materyali burada değil, secure_arena'da yaşar.
 * ================================================================ */
struct app_state {
    /* Bellek güvenliği */
    struct secure_arena arena;

    /* ── Peer oturumları (Faz 6.3) ── */
    struct peer_session peers[NOX_MAX_PEERS];
    int      active_peer_idx;      /* aktif peer indeksi, başta -1 */

    /* Kriptografi — pointer'lar arena'ya işaret eder */
    uint8_t *master_key;         /* arena'da, 32 byte                */
    uint8_t *db_key;             /* arena'da, 32 byte                */
    uint8_t *session_key;        /* arena'da, 32 byte                */
    uint8_t *my_static_priv;     /* arena'da, 32 byte (Curve25519)  */
    uint8_t *my_static_pub;      /* arena'da, 32 byte (Curve25519)  */

    /* H-1/H-2: onion seed — claim imzası için Ed25519 tohumu.
     * sodium_malloc'da (mlock+guard page) — ARENA'DA DEĞİL:
     * arena Tor ölümünde yıkılır, imza anahtarı onion kimliğinin
     * özüdür ve cleanup'a kadar yaşamalıdır. 32 byte. */
    uint8_t *my_onion_seed;

    /* Kullanılmayan eski tek-peer alanları (ghost mode fallback değil) —
     * çoklu peer (peers[]) aktif; bunlar kaldırılabilir. */
    struct noise_session *session; /* arena'da veya NULL              */
    struct noise_handshake *hs;  /* aktif handshake veya NULL         */
    struct timespec handshake_start; /* handshake başlangıç zamanı     */
    struct timespec tofu_start;    /* TOFU_PENDING başlangıç zamanı  */

    /* Handshake rate limiting — 60 saniyede max 5 deneme
     * Y-4 FIX: inbound ve outbound ayrı bütçe — biri diğerini DoS edemez.
     * Eski hs_attempt_count/hs_window_start outbound için korunur (compat). */
    int      hs_attempt_count;   /* outbound penceredeki deneme       */
    time_t   hs_window_start;    /* outbound pencere başlangıcı       */
    int      hs_inbound_count;   /* inbound penceredeki deneme        */
    time_t   hs_inbound_window_start;

    /* Tor */
    int      tor_ctrl_fd;        /* Tor Control Protocol fd          */
    pid_t    tor_pid;            /* Tor process PID                  */
    char     onion_addr[NOX_ONION_LEN + 1]; /* kendi .onion adresimiz */
    char     torrc_path[NOX_PATH_MAX];   /* torrc dosya yolu         */
    char     tor_data_dir[NOX_PATH_MAX]; /* tor veri dizini           */
    int      tor_data_fd;        /* O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC — F3: dar Landlock silme kuralı */

    /* Network */
    int      epoll_fd;           /* epoll instance                   */
    int      listen_fd;          /* incoming peer listener veya -1   */
    int      peer_fd;            /* aktif peer bağlantısı veya -1    */
    char     listen_path[NOX_PATH_MAX]; /* listener socket yolu       */
    char     socks_path[NOX_PATH_MAX];  /* Tor SOCKS socket yolu      */
    uint32_t tx_seq;             /* gönderme sıra numarası           */
    uint32_t rx_seq;             /* alma sıra numarası               */

    /* Peer recv buffer — frame biriktirme (static local'den taşındı) */
    uint8_t  recv_buf[RECV_BUF_CAPACITY];
    size_t   recv_pos;           /* buffer'da mevcut byte sayısı      */

    /* Peer State Machine */
    peer_state_t peer_state;     /* mevcut peer bağlantı durumu       */
    char     connect_target[NOX_ONION_LEN + 1]; /* /connect hedef adresi */

    /* Durum */
    bool     running;            /* false olunca event loop çıkar (non-hardened: UI) */
    nox_hardbool_t first_run;    /* hardened: ilk çalıştırma mı      */
    nox_hardbool_t ghost_mode;   /* hardened: --ghost SQLite yok     */
    nox_hardbool_t allow_unsandboxed_fs; /* hardened: Landlock bypass */
    nox_hardbool_t require_landlock_resolve_unix; /* F1: ABI<9'da fail-closed */
    nox_hardbool_t queue_flushed;/* hardened: kuyruk gönderildi      */
    size_t   prompt_display_len; /* prompt'un terminal karakter genişliği */

    /* Config yolları — NOX_PATH_MAX yeterli, PATH_MAX stack'i taşırır */
    char     config_dir[NOX_PATH_MAX]; /* Log/hata mesajı ve tor_data/SQLite path türetiminde kullanılır; hassas dosya I/O'su config_dir_fd üzerinden */
    int      config_dir_fd;      /* O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC, main:ensure_config_dir'de açılır — crypto/db I/O'su openat ile bu fd üzerinden */
    char     identity_path[NOX_PATH_MAX]; /* YALNIZCA log/hata mesajı için — I/O için config_dir_fd + "identity.key" openat */
    char     contacts_path[NOX_PATH_MAX]; /* YALNIZCA log/hata mesajı için — I/O için config_dir_fd + "contacts.db" (db_init) */

    /* TOFU State */
    nox_hardbool_t tofu_pending; /* hardened */
    int      tofu_peer_fd;
    char     tofu_onion[NOX_ONION_LEN + 1];
    char     tofu_name[NOX_CONTACT_NAME_LEN + 1];
    uint8_t  tofu_new_key[NOX_KEY_LEN];
    /* C2 FIX: TOFU slot-recycling token'ı — y/n onayı prompt anındaki
     * örneğe (epoch + fp) bağlanır; slot yenilendiyse uyuşmazlık → ret. */
    uint64_t tofu_epoch;                  /* monotonic sayaç (her prompt ++) */
    uint64_t tofu_prompt_epoch;           /* cevaplanabilir prompt epoch'u (0 = yok) */
    uint8_t  tofu_prompt_fp[NOX_KEY_LEN]; /* ekrandaki fp'nin snapshot'ı */
    char     active_peer_onion[NOX_ONION_LEN + 1];

    /* Async stdin buffering */
    char    *stdin_buf;
    size_t   stdin_len;
    size_t   stdin_cap;
    nox_hardbool_t stdin_closed; /* hardened: K-4 EOF busy-loop */

    /* Linenoise editör (Faz E — TTY multiplexing, yalnızca ln_active iken) */
    struct linenoiseState ln_state;
    char    *ln_buf;           /* sodium_malloc(NOX_EDIT_CAP), TTY modunda */
    int      ln_active;        /* 1 = TTY'de linenoise aktif (isatty) */
    int      ln_suspend_depth; /* G-2: refcount — suspend nesting güvenli, 0=görünür */

    /* Pluggable Transport (Faz 6.2) */
    enum tor_transport_type transport_type;
    char     obfs4_bridge_line[512];

    /* Asenkron Dosya İşlemleri */
    int      downloads_dir_fd; /* O_DIRECTORY|O_NOFOLLOW — tüm dosya I/O openat(downloads_dir_fd, ...) */
    char     downloads_dir[NOX_PATH_MAX]; /* YALNIZCA log için — I/O için downloads_dir_fd */
};

/* C2: TOFU token sabit boyut eşitlikleri — sodium_memcmp(..., NOX_KEY_LEN)
 * çağrılarının iki tarafı aynı boyutta kalmalı (regresyon koruması). */
NOX_STATIC_ASSERT(sizeof(((struct peer_session *)0)->tofu_new_key) ==
                  sizeof(((struct app_state *)0)->tofu_prompt_fp),
                  "C2: tofu_prompt_fp tofu_new_key ile aynı boyutta olmalı");

/* Aktif peer'a hızlı erişim — NULL-safe. C4: çift uç bound — idx < 0 (yok)
 * VE idx >= NOX_MAX_PEERS (dışı) → NULL (fail-closed). state_machine.c reset
 * yolunda aynı bound'u uygular (regresyon çifti). */
#define ACTIVE_PEER(state) \
    ((state)->active_peer_idx >= 0 && \
         (unsigned)(state)->active_peer_idx < NOX_MAX_PEERS \
         ? &(state)->peers[(state)->active_peer_idx] : NULL)

extern volatile sig_atomic_t g_shutdown;
extern volatile sig_atomic_t g_tor_died;
extern volatile sig_atomic_t g_tor_pid;

#endif /* PARANOID_TYPES_H */
