/* SPDX-License-Identifier: GPL-3.0-or-later
 * common.h — noxtor-cli temel tanımlar, hata kodları, yardımcı makrolar
 *
 * Bu dosya projenin tüm .c dosyaları tarafından include edilir.
 * Hiçbir implementasyon içermez — yalnızca tanımlar.
 */

#ifndef PARANOID_COMMON_H
#define PARANOID_COMMON_H

/* Feature macros — diğer include'lardan önce */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

/* ================================================================
 * TEST HOOK'I RELEASE'A SIZDIRMA KORUMASI
 *
 * RELEASE_FLAGS -DNDEBUG tanımlar; test/fuzz/differential derlemeleri
 * -DNOISE_TEST_DETERMINISTIC kullanır ama NDEBUG tanımlamaz. İkisi birden
 * görülürse test hook'ları (handshake_inject_ephemeral, handshake_get_k vb.)
 * üretim binary'sine giriyor ve ephemeral key rastgelelik yerine enjeksiyona
 * açılıyor demektir. Derlemeyi kırarak durdur.
 * ================================================================ */
#if defined(NDEBUG) && defined(NOISE_TEST_DETERMINISTIC)
#error "NOISE_TEST_DETERMINISTIC release derlemesinde kullanılamaz"
#endif

/* ================================================================
 * PLATFORM SEÇİMİ — yalnız build sistemi tanımlar
 *
 * Varsayılan Linux/x86 build'de NOX_PLATFORM_ANDROID tanımsızdır.
 * Android/arm64 hedefi (`make android release`) bunu tanımlar:
 *   - Landlock yok  → NOX_NO_LANDLOCK
 *   - Uygulama seccomp politikası yok → NO_SECCOMP
 *   - x86 CET/CPUID/RDTSC asm yok → NOX_NO_X86_ASM
 * Android'de kernel/zygote seccomp + SELinux dosya kısıtları kullanılır.
 *
 * `NOX_NO_X86_ASM` ayrıca doğrudan da verilebilir (gelecekteki Linux/arm64
 * profili); Makefile Android build'inde açıkça tanımlar. `asm_utils.h`
 * include sırasına duyarlı olmasın diye bayrak derleme komutuna da girer.
 *
 * __aarch64__ / __ANDROID__ otomatik algılaması bilinçli olarak YOK:
 * aynı kaynak normal x86 build'e sızmamalı.
 * ================================================================ */
#if defined(NOX_PLATFORM_ANDROID)
#  ifndef NOX_NO_LANDLOCK
#    define NOX_NO_LANDLOCK 1
#  endif
#  ifndef NO_SECCOMP
#    define NO_SECCOMP 1
#  endif
#  ifndef NOX_NO_X86_ASM
#    define NOX_NO_X86_ASM 1
#  endif
#endif

/* ================================================================
 * STANDART INCLUDE'LAR
 * ================================================================ */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>       /* pid_t, sysconf */
#include <linux/limits.h> /* PATH_MAX */

/* ================================================================
 * PROJE SABİTLERİ
 * ================================================================ */
#define PARANOID_VERSION       "0.1.0"
#define PARANOID_APP_NAME      "paranoidcli"
#define PARANOID_CONFIG_DIR    ".config/paranoidcli"

/* Kriptografi sabitleri */
#define NOX_KEY_LEN            32U       /* tüm key'ler 32 byte */
#define NOX_NONCE_LEN          24U       /* XChaCha20-Poly1305 nonce */
#define NOX_MAC_LEN            16U       /* Poly1305 MAC */
#define NOX_SALT_LEN           16U       /* Argon2id salt */
#define NOX_CANARY_LEN         16U       /* arena canary */

/* Mesajlaşma sabitleri */
#define NOX_MAX_MSG_LEN        4096U     /* tek mesaj üst sınır (frame kapasitesi ile uyumlu) */
#define NOX_EDIT_CAP           NOX_MAX_MSG_LEN /* linenoise edit buffer cap = tek mesaj (Faz E) */
#define NOX_CHUNK_SIZE         4096U     /* dosya transfer chunk */
#define NOX_FRAME_MAGIC        0xDEADC0DEU

/* PIN politikası */
#define NOX_PIN_MIN_LEN        8U
#define NOX_PIN_MAX_LEN        128U

/* Onion adresi */
#define NOX_ONION_LEN          62U       /* 56 + ".onion" */
#define NOX_ONION_B32_LEN      56U       /* base32 kısım (suffix hariç) */
#define NOX_ONION_BODY_LEN     35U       /* v3 body: pub(32)+checksum(2)+version(1) */
#define NOX_VIRTUAL_PORT       9876U     /* HS virtual port (sabit) */
#define NOX_ONION_KEY_B64_MAX 88U  /* ED25519-V3 private key base64 (buffer sınırı) */

/* H-1/H-2: Handshake claim payload v1 — onion ↔ static key binding.
 * [ver(1) | onion(62) | ed25519_sig(64)] = 127 byte.
 * sig = Ed25519_Sign(onion_seed, "noxtor-bind-v1" || onion || my_static_pub).
 * Yalnızca v1 formatı kabul edilir — legacy (56+NUL/63B) payload'ın
 * hiçbir kod yolu yoktur (hard cut, beta kararı). */
#define NOX_HS_PAYLOAD_V1_VER  0x01U
#define NOX_HS_PAYLOAD_V1_LEN  127U

/* Contact */
#define NOX_CONTACT_NAME_LEN   64U

/* Config yol limiti — PATH_MAX (4096) stack'te çok yer kaplar */
#define NOX_PATH_MAX           512U

/* ================================================================
 * PER-PEER TIMEOUT'LAR — event_loop.c süpürme döngüsü
 *
 * Kod içinde magic number yok; hepsi buradan yönetilir.
 * Handshake/TOFU/idle CLOCK_MONOTONIC, dosya RX chunk time(NULL)
 * ile sayılır.
 * ================================================================ */
#define NOX_HANDSHAKE_TIMEOUT_SEC  30     /* HS tamamlanmazsa kopar */
#define NOX_TOFU_TIMEOUT_SEC       120    /* TOFU prompt'u cevapsız kalırsa (2 dk) */
#define NOX_FILE_CHUNK_TIMEOUT_SEC 60     /* RX chunk gelmezse sender sessiz */
#define NOX_PEER_IDLE_TIMEOUT_SEC  3600   /* ST_ACTIVE/FILE idle (1 saat) */
#define NOX_HALFFRAME_TIMEOUT_SEC  60     /* Yarım frame beklemesi (M-2) */

/* ================================================================
 * HATA KODLARI — nox_err_t
 *
 * Negatif errno tarzı. NOX_ERR_AUTH ayrı çünkü Noise MAC hatası
 * ile I/O hatasını karıştırmak tehlikeli.
 * ================================================================ */
typedef enum {
    NOX_OK              =  0,
    NOX_ERR_ALLOC       = -1,   /* bellek ayırma hatası              */
    NOX_ERR_CRYPTO      = -2,   /* genel kriptografi hatası          */
    NOX_ERR_IO          = -3,   /* dosya / socket I/O hatası         */
    NOX_ERR_PROTO       = -4,   /* Noise protokol hatası             */
    NOX_ERR_AUTH        = -5,   /* MAC doğrulama başarısız           */
    NOX_ERR_LOCKED      = -6,   /* mlock / MAP_LOCKED başarısız      */
    NOX_ERR_PIN         = -7,   /* PIN geçersiz / çok kısa           */
    NOX_ERR_CONFIG      = -8,   /* config dizin / dosya hatası       */
    NOX_ERR_TOR         = -9,   /* Tor spawn / kontrol hatası        */
    NOX_ERR_NET         = -10,  /* ağ bağlantı hatası                */
    NOX_ERR_DB          = -11,  /* SQLite hatası                     */
    NOX_ERR_OVERFLOW    = -12,  /* arena / buffer taşması            */
    NOX_ERR_STATE       = -13,  /* geçersiz state geçişi             */
    NOX_ERR_NOT_FOUND   = -14,  /* aranan öğe bulunamadı             */
    NOX_ERR_LANDLOCK_UNSUPPORTED = -15,  /* sandbox kurulamadı (C-2)  */
    NOX_ERR_TIMEOUT     = -16,  /* işlem zaman aşımı                 */
    NOX_ERR_PEER        = -17,  /* peer kimliği doğrulanamadı        */
    NOX_ERR_ONION       = -18,  /* onion/ServiceID doğrulama hatası  */
    NOX_ERR_QUOTA       = -19,  /* dosya boyutu/kota sınırı          */
    NOX_ERR_AGAIN       = -20,  /* geçici meşgul; tekrar denenebilir */
} nox_err_t;

/* Hata kodu → okunabilir string */
const char *nox_strerror(nox_err_t err);

/* PIN doğrulama — terminal'den bağımsız, test edilebilir */
nox_err_t validate_pin(const char *pin, size_t raw_len);

/* ================================================================
 * LOG SİSTEMİ — prototip ve makrolar
 *
 * Release build'de LOG_LEVEL_DEBUG tamamen derlenmeden çıkar.
 * CBMC: __VA_OPT__ ve __builtin_c23_va_start C23 sorunlarını bypass eder.
 * ================================================================ */
typedef enum {
    LOG_LEVEL_DEBUG = 0,
    LOG_LEVEL_INFO  = 1,
    LOG_LEVEL_WARN  = 2,
    LOG_LEVEL_ERROR = 3,
    LOG_LEVEL_FATAL = 4,
} log_level_t;

/* Modül tanımlayıcıları — renk kodlaması log.c'de */
typedef enum {
    LOG_MOD_MAIN  = 0,
    LOG_MOD_NOISE,
    LOG_MOD_CRYPTO,
    LOG_MOD_TOR,
    LOG_MOD_NET,
    LOG_MOD_DB,
    LOG_MOD_HARD,
    LOG_MOD_UI,
    LOG_MOD_FRAME,
    LOG_MOD_ARENA,
    LOG_MOD_COUNT,    /* sentinel — toplam modül sayısı */
} log_module_t;

/* Asıl log fonksiyonu — log.c'de implemente edilir */
void nox_log_impl(log_level_t level, log_module_t mod,
                  const char *file, int line,
                  const char *fmt, ...)
    __attribute__((format(printf, 5, 6)));

/* Hex dump — key debug için kritik */
void nox_hexdump(log_module_t mod, const char *label,
                 const void *data, size_t len);

/*
 * Log makroları — kaynak dosya ve satır otomatik eklenir.
 * DEBUG seviyesi release'de derlenmeden çıkar.
 */
#ifdef DEBUG
  #ifdef __CPROVER__
    /* CBMC: __VA_OPT__ desteklemiyor, basit variadic makro */
    #define NOX_DEBUG(mod, fmt, ...) \
        nox_log_impl(LOG_LEVEL_DEBUG, (mod), __FILE__, __LINE__, fmt, ##__VA_ARGS__)
  #else
    #define NOX_DEBUG(mod, fmt, ...) \
        nox_log_impl(LOG_LEVEL_DEBUG, (mod), __FILE__, __LINE__, \
                     fmt __VA_OPT__(,) __VA_ARGS__)
  #endif
#else
  #define NOX_DEBUG(mod, fmt, ...)  /* sıfır overhead */
#endif

#ifdef __CPROVER__
  #define NOX_INFO(mod, fmt, ...) \
      nox_log_impl(LOG_LEVEL_INFO, (mod), __FILE__, __LINE__, fmt, ##__VA_ARGS__)
  #define NOX_WARN(mod, fmt, ...) \
      nox_log_impl(LOG_LEVEL_WARN, (mod), __FILE__, __LINE__, fmt, ##__VA_ARGS__)
  #define NOX_ERROR(mod, fmt, ...) \
      nox_log_impl(LOG_LEVEL_ERROR, (mod), __FILE__, __LINE__, fmt, ##__VA_ARGS__)
  #define NOX_FATAL(mod, fmt, ...) \
      nox_log_impl(LOG_LEVEL_FATAL, (mod), __FILE__, __LINE__, fmt, ##__VA_ARGS__)
#else
  #define NOX_INFO(mod, fmt, ...) \
      nox_log_impl(LOG_LEVEL_INFO, (mod), __FILE__, __LINE__, \
                   fmt __VA_OPT__(,) __VA_ARGS__)
  #define NOX_WARN(mod, fmt, ...) \
      nox_log_impl(LOG_LEVEL_WARN, (mod), __FILE__, __LINE__, \
                   fmt __VA_OPT__(,) __VA_ARGS__)
  #define NOX_ERROR(mod, fmt, ...) \
      nox_log_impl(LOG_LEVEL_ERROR, (mod), __FILE__, __LINE__, \
                   fmt __VA_OPT__(,) __VA_ARGS__)
  #define NOX_FATAL(mod, fmt, ...) \
      nox_log_impl(LOG_LEVEL_FATAL, (mod), __FILE__, __LINE__, \
                   fmt __VA_OPT__(,) __VA_ARGS__)
#endif

/* ================================================================
 * UTILITY MAKROLARI
 * ================================================================ */

/* Dizi eleman sayısı — pointer girdi derleme zamanında yakalanmaz;
 * yalnızca gerçek dizi ile kullanılmalıdır. */
#define ARRAY_SIZE(arr)  (sizeof(arr) / sizeof((arr)[0]))

/* Kullanılmayan parametre uyarısını bastır */
#define UNUSED(x)        ((void)(x))

/* Compile-time assert (C23 static_assert zaten var ama alias) */
#if defined(__ESBMC__)
  /* ESBMC: static_assert (C23) desteklenmiyor — _Static_assert (C11) kullan */
  #define NOX_STATIC_ASSERT(cond, msg)  _Static_assert((cond), msg)
#elif defined(__CPROVER__)
  /* CBMC: static_assert C23'ü parse edemiyor — skip */
  #define NOX_STATIC_ASSERT(cond, msg)  extern int __CPROVER_constant_time_0[(cond) ? 1 : -1]
#else
  #define NOX_STATIC_ASSERT(cond, msg)  static_assert((cond), msg)
#endif

/* Güvenli minimum/maksimum — çift değerlendirme yok (C23 typeof) */
#if defined(__CPROVER__) || defined(__ESBMC__)
  /* CBMC/ESBMC: typeof GCC extension'ını parse edemiyor — basit makro */
  #define NOX_MIN(a, b)  ((a) < (b) ? (a) : (b))
  #define NOX_MAX(a, b)  ((a) > (b) ? (a) : (b))
#else
  #define NOX_MIN(a, b)  ({ typeof(a) _a = (a); typeof(b) _b = (b); \
                            _a < _b ? _a : _b; })
  #define NOX_MAX(a, b)  ({ typeof(a) _a = (a); typeof(b) _b = (b); \
                            _a > _b ? _a : _b; })
#endif

/* ================================================================
 * HARDENED BOOLEAN — GCC hardbool (control-flow hardening)
 *
 * hardbool(0): false=0x00, true=0xff. Bu iki temsil dışındaki her
 * değer (fault injection, uninitialized 0xdb) kullanımda __builtin_trap
 * ile yakalanır. GCC >=14 destekler; altında fallback bool.
 * ================================================================ */
#if defined(__GNUC__) && __GNUC__ >= 14
typedef unsigned char __attribute__((hardbool(0))) nox_hardbool_t;
#else
typedef bool nox_hardbool_t;
#endif

#endif /* PARANOID_COMMON_H */
