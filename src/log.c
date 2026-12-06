/* SPDX-License-Identifier: GPL-3.0-or-later
 * log.c — noxtor-cli renkli log altyapısı
 *
 * Terminal modunda çıktı stderr'e gider, stdout mesajlaşma için temiz kalır;
 * TUI aktifse mesaj TUI sohbet tamponuna yazılır.
 * Release build'de LOG_LEVEL_DEBUG çağrıları derlenmeden çıkar
 * (common.h'deki makro ile).
 *
 * Renk kodlaması:
 *   [MAIN ] → beyaz        [NOISE] → cyan
 *   [TOR  ] → sarı         [NET  ] → mavi
 *   [DB   ] → magenta      [HARD ] → kırmızı
 *   [UI   ] → yeşil        [FRAME] → beyaz dim
 *   [ARENA] → cyan dim
 */

#include "common.h"
#include "types.h"
#include "tui.h"

#include <stdarg.h>
#include <stdio.h>
#include <time.h>

/* Global flags — tanım burada, extern types.h'de */
volatile sig_atomic_t g_shutdown = 0;
volatile sig_atomic_t g_tor_died = 0;
volatile sig_atomic_t g_tor_pid = 0;

/* ================================================================
 * ANSI RENK KODLARI
 * ================================================================ */
#define CLR_RESET   "\033[0m"
#define CLR_BOLD    "\033[1m"
#define CLR_DIM     "\033[2m"
#define CLR_RED     "\033[31m"
#define CLR_GREEN   "\033[32m"
#define CLR_YELLOW  "\033[33m"
#define CLR_BLUE    "\033[34m"
#define CLR_MAGENTA "\033[35m"
#define CLR_CYAN    "\033[36m"
#define CLR_WHITE   "\033[37m"

/* ================================================================
 * MODÜL İSİMLERİ VE RENKLERİ
 * ================================================================ */
struct mod_info {
    const char *name;   /* 5 karakter, sabit genişlik */
    const char *color;
};

static const struct mod_info modules[LOG_MOD_COUNT] = {
    [LOG_MOD_MAIN]   = { "MAIN ", CLR_WHITE   },
    [LOG_MOD_NOISE]  = { "NOISE", CLR_CYAN    },
    [LOG_MOD_CRYPTO] = { "CRYPT", CLR_CYAN CLR_BOLD },
    [LOG_MOD_TOR]    = { "TOR  ", CLR_YELLOW  },
    [LOG_MOD_NET]    = { "NET  ", CLR_BLUE    },
    [LOG_MOD_DB]     = { "DB   ", CLR_MAGENTA },
    [LOG_MOD_HARD]   = { "HARD ", CLR_RED     },
    [LOG_MOD_UI]     = { "UI   ", CLR_GREEN   },
    [LOG_MOD_FRAME]  = { "FRAME", CLR_DIM CLR_WHITE },
    [LOG_MOD_ARENA]  = { "ARENA", CLR_DIM CLR_CYAN  },
};

/* ================================================================
 * LOG SEVİYE İSİMLERİ VE RENKLERİ
 * ================================================================ */
struct level_info {
    const char *tag;
    const char *color;
};

static const struct level_info levels[] = {
    [LOG_LEVEL_DEBUG] = { "DBG", CLR_DIM     },
    [LOG_LEVEL_INFO]  = { "INF", CLR_WHITE   },
    [LOG_LEVEL_WARN]  = { "WRN", CLR_YELLOW  },
    [LOG_LEVEL_ERROR] = { "ERR", CLR_RED     },
    [LOG_LEVEL_FATAL] = { "FTL", CLR_BOLD CLR_RED },
};

/* ================================================================
 * ZAMAN DAMGASI — monotonic olmayan ama okunabilir
 *
 * E-1 FIX: clock_gettime() ve localtime_r() hata kontrolü eklendi.
 * ================================================================ */
static void print_timestamp(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        fprintf(stderr, "%s??:??:??.???%s", CLR_DIM, CLR_RESET);
        return;
    }

    struct tm tm_buf;
    if (!localtime_r(&ts.tv_sec, &tm_buf)) {
        fprintf(stderr, "%s??:??:??.???%s", CLR_DIM, CLR_RESET);
        return;
    }

    fprintf(stderr, "%s%02d:%02d:%02d.%03ld%s",
            CLR_DIM,
            tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec,
            ts.tv_nsec / 1000000L,
            CLR_RESET);
}

/* M-25 FIX: Log injection koruması — \n ve \r karakterlerini temizle */
static void sanitize_log_newlines(char *str) {
  for (char *p = str; *p; p++) {
    if (*p == '\n' || *p == '\r')
      *p = ' ';
  }
}

/* ================================================================
 * ANA LOG FONKSİYONU
 *
 * Format: [HH:MM:SS.mmm] [SEV] [MODÜL] mesaj    (dosya:satır)
 * ================================================================ */
void nox_log_impl(log_level_t level, log_module_t mod,
                  const char *file, int line,
                  const char *fmt, ...)
{
    if ((unsigned)mod >= LOG_MOD_COUNT)
        mod = LOG_MOD_MAIN;

    if ((unsigned)level > LOG_LEVEL_FATAL)
        level = LOG_LEVEL_INFO;

    /* ── TUI aktif mi? ── */
    if (tui_is_active()) {
        /* Düz metin formatı — ANSI kodu yok */
        char msg[2048];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(msg, sizeof(msg), fmt, ap);
        va_end(ap);
        sanitize_log_newlines(msg);

        char line_buf[2200];
        snprintf(line_buf, sizeof(line_buf), "[LOG] [%s] [%s] %s",
                 levels[level].tag, modules[mod].name, msg);
        tui_chat_append(line_buf);
        return;
    }

    /* ── Terminal modu — mevcut ANSI renkli çıktı ── */

    /* Zaman damgası */
    fprintf(stderr, "[");
    print_timestamp();
    fprintf(stderr, "] ");

    /* Seviye */
    fprintf(stderr, "[%s%s%s] ",
            levels[level].color,
            levels[level].tag,
            CLR_RESET);

    /* Modül */
    fprintf(stderr, "[%s%s%s] ",
            modules[mod].color,
            modules[mod].name,
            CLR_RESET);

    /* Mesaj — M-25 FIX: newline sanitization */
    char msg[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    sanitize_log_newlines(msg);
    fputs(msg, stderr);

    /* Kaynak dosya — yalnızca debug build */
#ifdef DEBUG
    /* Dosya yolundan sadece basename al */
    const char *base = file;
    for (const char *p = file; *p; p++) {
        if (*p == '/')
            base = p + 1;
    }
    fprintf(stderr, "  %s(%s:%d)%s", CLR_DIM, base, line, CLR_RESET);
#else
    (void)file;
    (void)line;
#endif

    fprintf(stderr, "\n");
    fflush(stderr);
}

/* ================================================================
 * HEX DUMP — binary data görselleştirme
 *
 * Key debug için kritik. Her satırda 16 byte, ASCII karşılığı ile.
 * Yalnızca DEBUG build'de çalışır (çağıran makro kontrol eder).
 * ================================================================ */
void nox_hexdump(log_module_t mod, const char *label,
                 const void *data, size_t len)
{
#ifdef DEBUG
    if (!data || len == 0)
        return;

    const uint8_t *p = (const uint8_t *)data;

    NOX_DEBUG(mod, "hexdump: %s (%zu bytes)", label, len);

    for (size_t off = 0; off < len; off += 16) {
        /* Offset */
        fprintf(stderr, "  %04zx: ", off);

        /* Hex */
        for (size_t i = 0; i < 16; i++) {
            if (off + i < len)
                fprintf(stderr, "%02x ", p[off + i]);
            else
                fprintf(stderr, "   ");
            if (i == 7)
                fprintf(stderr, " ");
        }

        fprintf(stderr, " |");

        /* ASCII */
        for (size_t i = 0; i < 16 && off + i < len; i++) {
            uint8_t c = p[off + i];
            fprintf(stderr, "%c", (c >= 0x20 && c < 0x7f) ? (char)c : '.');
        }

        fprintf(stderr, "|\n");
    }
    fflush(stderr);
#else
    (void)mod; (void)label; (void)data; (void)len;
#endif
}

/* ================================================================
 * HATA KODU → STRING
 *
 * F-1 FIX: Tüm nox_err_t enum değerleri eklendi.
 * NOT: tüm enum değerleri ayrıca listelenir; bilinmeyen değer için
 * default "bilinmeyen hata kodu" döner.
 * ================================================================ */
const char *nox_strerror(nox_err_t err)
{
    switch (err) {
    case NOX_OK:           return "başarılı";
    case NOX_ERR_ALLOC:    return "bellek ayırma hatası";
    case NOX_ERR_CRYPTO:   return "kriptografi hatası";
    case NOX_ERR_IO:       return "I/O hatası";
    case NOX_ERR_PROTO:    return "protokol hatası";
    case NOX_ERR_AUTH:     return "MAC doğrulama başarısız";
    case NOX_ERR_LOCKED:   return "bellek kilitleme başarısız";
    case NOX_ERR_PIN:      return "geçersiz PIN";
    case NOX_ERR_CONFIG:   return "yapılandırma hatası";
    case NOX_ERR_TOR:      return "Tor hatası";
    case NOX_ERR_NET:      return "ağ hatası";
    case NOX_ERR_DB:       return "veritabanı hatası";
    case NOX_ERR_OVERFLOW: return "taşma hatası";
    case NOX_ERR_STATE:    return "geçersiz durum geçişi";
    case NOX_ERR_NOT_FOUND:return "öğe bulunamadı";
    case NOX_ERR_LANDLOCK_UNSUPPORTED: return "Landlock desteklenmiyor (kernel 5.13+ gerekli)";
    case NOX_ERR_TIMEOUT:  return "zaman aşımı";
    case NOX_ERR_PEER:     return "peer kimliği doğrulanamadı";
    case NOX_ERR_ONION:    return "onion kimlik doğrulama hatası";
    case NOX_ERR_QUOTA:    return "dosya boyutu/kota sınırı aşıldı";
    case NOX_ERR_AGAIN:    return "kaynak meşgul — tekrar deneyin";
    default:                          return "bilinmeyen hata kodu";
    }
}

/* ================================================================
 * PIN DOĞRULAMA — test edilebilir saf fonksiyon
 *
 * Kurallar:
 *   1. Minimum NOX_PIN_MIN_LEN (8) byte
 *   2. Maksimum NOX_PIN_MAX_LEN (128) byte
 *   3. Embedded null byte yasak (binary injection)
 *   4. NUL, C0 kontrol karakterleri ve DEL reddedilir; 0x80-0xFF
 *      (UTF-8 dâhil tüm yüksek byte'lar) passthrough'dur.
 *
 * B-1 FIX: Döngü düzeyinde sabit zamanlı karakter kontrolü.
 * Erken çıkış yok, tüm karakterler her zaman taranır.
 * Not: Hata karar noktası (NOX_ERROR) sabit zamanlı değildir,
 *       PIN validator için pratik risk oluşturmez.
 *
 * Terminal'e bağımlı DEĞİL — unit test edilebilir.
 * ================================================================ */
nox_err_t validate_pin(const char *pin, size_t raw_len)
{
    if (!pin)
        return NOX_ERR_PIN;

    /* Uzunluk kontrolleri */
    if (raw_len < NOX_PIN_MIN_LEN) {
        NOX_ERROR(LOG_MOD_MAIN,
                  "PIN çok kısa: %zu byte (minimum %u)",
                  raw_len, NOX_PIN_MIN_LEN);
        return NOX_ERR_PIN;
    }

    if (raw_len > NOX_PIN_MAX_LEN) {
        NOX_ERROR(LOG_MOD_MAIN,
                  "PIN çok uzun: %zu byte (maksimum %u)",
                  raw_len, NOX_PIN_MAX_LEN);
        return NOX_ERR_PIN;
    }

    /*
     * B-1 FIX: Döngü düzeyinde sabit zamanlı karakter kontrolü.
     * Tüm karakterleri tara, erken çıkış yok.
     * Karar noktası NOX_ERROR sabit zamanlı değildir — PIN context'inde
     * exploit edilebilirliği tartışmalıdır.
     *
     * UTF-8: 0x80-0xFF arası byte'lara dokunulmaz (UTF-8 passthrough).
     * Geçersiz UTF-8 başlangıç byte'ları (0xC0, 0xC1, 0xFE, 0xFF)
     * kontrol edilmez PIN için pratik risk yok.
     *
     * CBMC: pointer aliasing ile unsigned char erişimi — signed→unsigned
     * cast false positive'ini önlemek için.
     */
    int bad = 0;
    const unsigned char *uptr = (const unsigned char *)pin;
    for (size_t i = 0; i < raw_len; i++) {
        unsigned char c = uptr[i];
        
        /* Null byte kontrolü */
        bad |= (c == 0x00) ? 1 : 0;
        
        /* Kontrol karakterleri (tab hariç) */
        bad |= (c < 0x20 && c != '\t') ? 1 : 0;
        
        /* DEL karakteri */
        bad |= (c == 0x7F) ? 1 : 0;
    }

    if (bad) {
        NOX_ERROR(LOG_MOD_MAIN, "PIN geçersiz karakter içeriyor");
        return NOX_ERR_PIN;
    }

    return NOX_OK;
}
