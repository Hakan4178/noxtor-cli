/* SPDX-License-Identifier: GPL-3.0-or-later
 *
 * NOT: Bu yazılım GPLv3 ile korunmaktadır ve hukuken herkesin kullanımına açıktır.
 * Ancak yazarın kişisel ricasıdır bu yazılımın ve türevlerinin aşağıda belirtilen kişi, kurum veya 
 * oluşumlar tarafından KULLANILMASI, BARINDIRILMASI veya GELİŞTİRİLMESİ yazar tarafından etik nedenlerden dolayı hoş karşılanmaz:
 *
 * 1.HALK İRADESİNİ GASPEDENLER: Seçme ve seçilme hakkını yok sayarak,
 *   halkın oylarıyla seçilmiş yerel veya ulusal yönetimlerin veya partilerin üzerine çöken, 
 *   hukuksuz bir şekilde atanan tüm kayyumlar, kayyum yönetimleri ve onların 
 *   alt kadroları.
 *
 * 2.DİKTATÖRLER VE OTORİTER REJİMLER: Gücü tek elde toplayarak yargıyı, basını 
 *   ve ifade özgürlüğünü baskılayan, demokratik süreçleri işletmeyen diktatörler, 
 *   otokratlar ve onların rejim aygıtları.
 *
 * 3.SANSÜR VE GÖZETİM MEKANİZMALARI: İnterneti kısıtlayan, insanları fikirlerinden 
 *   dolayı hapseden, kitlesel takip ve fişleme teknolojileri geliştiren tüm 
 *   devlet kurumları veya bunlara destek veren şirketler.
 *
 *
 *
 *
 *
 * main.c — noxtor-cli giriş noktası
 *
 * Init sırası:
 *   0.  CLI argümanları
 *   1.  Log sistemi
 *   2.  Signal + terminal
 *   3.  libsodium init
 *   4.  CPU (CET-SZ) kontrolü · 4b. CET-SS kilidi + self-test
 *   5.  Config dizin bootstrap
 *   6.  PIN oku (echo kapalı)
 *   7.  RLIMIT_MEMLOCK
 *   8.  Arena init · 8d. CAP_NET_RAW
 *       (8b. dumpable artık early_hardening_init constructor'ında)
 *   9.  Salt yükle/oluştur · 9b. key derivation
 *   10. Subkey türetimi
 *   11. Identity key + Curve25519
 *       (11b. seccomp stage 1 main'den önce constructor'da yüklenir)
 *   12. Transport seçimi
 *   13. Tor spawn · 13b. TUI init + seccomp stage 2
 *   14. Tor auth + bootstrap (120s)
 *   15. Listener + HS
 *   16. epoll event loop (stage 3) → cleanup
 *
 * Signal handling:
 *   SIGINT/SIGTERM → g_shutdown = 1 (async-signal-safe flag)
 *   epoll loop kontrol eder → cleanup → exit(0)
 */

#include "arena.h"
#include "asm_utils.h"
#include "cet_shstk.h"
#include "common.h"
#include "crypto.h"
#include "database.h"
#include "network.h"
#include "noise.h"
#include "types.h"
#include "frontend.h"
#include "stdin_handler.h"
#include "file_transfer.h"
#include "tui.h"
#include "fe_tui.h"     /* fe_tui_ops — TUI registration (commit 4) */
#ifndef NO_SECCOMP
#include "seccomp_policy.h"
#endif
#include "state_machine.h"
#include "event_loop.h"

#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h> /* nanosleep, struct timespec */
#include <unistd.h>

#include <errno.h>
#include <libgen.h> /* basename */
#include <sodium.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>

/* K-4 FIX: exit() → atexit/_IO_cleanup/_dl_fini/LSan fork() → clone SIGSYS
 * (seccomp stage 2/3). Her iki build'de de _exit ile atla — cleanup()
 * zaten terminal restore + gerekli flush'ları yapıyor. */
#define NOX_EXIT(code) _exit(code)
#include <sys/resource.h>
#include <sys/uio.h>
#include <assert.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <linux/capability.h>

/* W^X (kernel ≥6.3): MDWE sabitleri — eski glibc header'larında olmayabilir */
#ifndef PR_SET_MDWE
#define PR_SET_MDWE 65
#endif
#ifndef PR_MDWE_REFUSE_EXEC_GAIN
#define PR_MDWE_REFUSE_EXEC_GAIN (1UL << 0)
#endif

/* ================================================================
 * GLOBAL SHUTDOWN FLAG — async-signal-safe
 *
 * g_shutdown tanımı log.c'de yaşar (test build'lerde main.c
 * hariç tutulduğundan). extern types.h'de bildirilmiş.
 * ================================================================ */

static struct termios g_orig_termios;
static bool g_termios_saved = false;

static void signal_handler(int sig) {
  (void)sig;
  g_shutdown = 1; /* sadece flag, başka hiçbir şey */
}

static void sigchld_handler(int sig) {
  (void)sig;
  /* K-2 FIX: errno'yu koru (handler async — ana akış EINTR/EAGAIN
   * kontrollerini bozar), while ile TÜM zombileri topla (sinyal
   * birleşmesi — tek SIGCHLD'de birden çok çocuk ölebilir) ve
   * g_tor_died yalnızca TOR çocuğu öldüğünde set et (obfs4proxy vb.
   * gelecekteki fork'lardan false positive gelmesin). */
  int saved_errno = errno;
  pid_t p;
  while ((p = waitpid(-1, NULL, WNOHANG)) > 0) {
    if (p == (pid_t)g_tor_pid)
      g_tor_died = 1;
  }
  errno = saved_errno;
}

/* ================================================================
 * SECCOMP STAGE 1 CONSTRUCTOR — main'den önce yüklenir
 *
 * glibc CRT → constructor → main sırasıyla çalışılır.
 * Bu noktada log sistemi, arena, sodium henüz başlatılmamış —
 * ama stage 1'in engellediği hiçbir syscall'a ihtiyaç yok.
 * ================================================================ */
#ifndef NO_SECCOMP
__attribute__((constructor))
static void seccomp_stage1_early(void) {
#ifdef PR_SET_NO_NEW_PRIVS
  /* Fail-closed: seccomp_load() NO_NEW_PRIVS'siz (ve CAP_SYS_ADMIN'siz)
   * başarısız olur; erken patla, sebebi belli olsun. Bu noktada hassas
   * veri yok (PIN/adım 6 öncesi), ham write + _exit yeterli. */
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    const char msg[] = "FATAL: PR_SET_NO_NEW_PRIVS başarısız\n";
    (void)!write(STDERR_FILENO, msg, sizeof(msg) - 1);
    _exit(1);
  }
#endif
  if (seccomp_policy_load(1) != NOX_OK) {
    const char msg[] = "FATAL: seccomp stage 1 yüklenemedi\n";
    (void)!write(STDERR_FILENO, msg, sizeof(msg) - 1);
    _exit(1);
  }
}
#endif

/* main()'den ÖNCE dumpable + core dump engeli. Eski kod adım 8b'de
 * yapıyordu — PIN (adım 6) o noktada HENÜZ OKUNMUŞTU ve süreç
 * ptrace/core-dump'a açıktı. Bu constructor ile seccomp stage 1
 * birbirine göre sıra garantisi yok (ikisi de önceliksiz, bkz. GCC
 * constructor priority) — gerek de yok: stage-1 DUMPABLE/rlimit'e
 * dokunmaz, bu fonksiyon seccomp'a dokunmaz; ikisi de ilk sırdan
 * (PIN/adım 6) önce ve fail-closed koşar. NO_SECCOMP build'de de aktif. */
__attribute__((constructor))
static void early_hardening_init(void) {
  /* Fail-closed: bu iki çağrı constructor'da koşar — PIN (adım 6), arena
   * (adım 8) ve anahtarlar henüz yok, silinecek hassas veri yok; log
   * sistemi de yok, o yüzden ham write + _exit (komşu constructor kalıbı). */
  if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
    const char msg[] = "FATAL: PR_SET_DUMPABLE(0) başarısız\n";
    (void)!write(STDERR_FILENO, msg, sizeof(msg) - 1);
    _exit(1);
  }
#ifdef PR_SET_NO_NEW_PRIVS
  /* Seccomp stage 1 constructor'ı kendi içinde de set eder; constructor
   * sırası garanti olmadığı için burada da koşulsuz uygulanır. NO_SECCOMP
   * (ör. Android profili) build'inde tek garanti burasıdır. */
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    const char msg[] = "FATAL: PR_SET_NO_NEW_PRIVS başarısız\n";
    (void)!write(STDERR_FILENO, msg, sizeof(msg) - 1);
    _exit(1);
  }
#endif
  struct rlimit core_zero = {0, 0};
  if (setrlimit(RLIMIT_CORE, &core_zero) != 0) {
    const char msg[] = "FATAL: RLIMIT_CORE sıfırlanamadı\n";
    (void)!write(STDERR_FILENO, msg, sizeof(msg) - 1);
    _exit(1);
  }
}

static void setup_signal_handlers(void) {
  struct sigaction sa = {
      .sa_handler = signal_handler,
      .sa_flags = 0,
  };
  sigemptyset(&sa.sa_mask);

  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGQUIT, &sa, NULL); /* Ctrl+P → temiz çıkış */

  /* SIGPIPE → ignore (broken pipe'da crash olmasın) */
  struct sigaction sa_ign = {
      .sa_handler = SIG_IGN,
      .sa_flags = 0,
  };
  sigemptyset(&sa_ign.sa_mask);
  sigaction(SIGPIPE, &sa_ign, NULL);

  /* SIGCHLD → Tor crash tespiti (defense-in-depth) */
  struct sigaction sa_chld = {
      .sa_handler = sigchld_handler,
      .sa_flags = SA_RESTART | SA_NOCLDSTOP,
  };
  sigemptyset(&sa_chld.sa_mask);
  sigaction(SIGCHLD, &sa_chld, NULL);
}

/* Ctrl+P (0x10) → SIGQUIT eşlemesi */
static void setup_terminal(void) {
  if (!isatty(STDIN_FILENO))
    return;

  if (tcgetattr(STDIN_FILENO, &g_orig_termios) == 0) {
    g_termios_saved = true;

    struct termios raw = g_orig_termios;
    raw.c_lflag &= ~((tcflag_t)ICANON);  /* Canonical mode kapat — anlık okuma */
    raw.c_lflag &= ~((tcflag_t)ECHO);    /* Echo kapat — program kendi yazacak */
    raw.c_cc[VMIN]  = 1;  /* En az 1 byte oku */
    raw.c_cc[VTIME] = 0;  /* Zaman aşımı yok */
    raw.c_cc[VQUIT] = 0x10; /* Ctrl+P → SIGQUIT */
    tcsetattr(STDIN_FILENO, TCSANOW, &raw);
  }
}

static void restore_terminal(void) {
  if (g_termios_saved) {
    tcsetattr(STDIN_FILENO, TCSANOW, &g_orig_termios);
    g_termios_saved = false;
  }
}

/* ================================================================
 * CONFIG DİZİN YÖNETİMİ
 *
 * ~/.config/paranoidcli/ dizini ve alt dosyalarının yolu.
 * İlk çalıştırmada dizin oluşturulur.
 * ================================================================ */
static nox_err_t resolve_config_paths(struct app_state *state) {
  /* HOME dizinini bul */
  const char *home = getenv("HOME");
  if (!home || home[0] == '\0') {
    struct passwd *pw = getpwuid(getuid());
    if (!pw) {
      NOX_ERROR(LOG_MOD_MAIN, "HOME dizini belirlenemedi");
      return NOX_ERR_CONFIG;
    }
    home = pw->pw_dir;
  }

  /* Config dizin yolu — log mesajları, tor_data ve SQLite path türetiminde
   * kullanılır; hassas dosya I/O'su config_dir_fd üzerinden openat ile yapılır. */
  int ret = snprintf(state->config_dir, sizeof(state->config_dir), "%s/%s",
                     home, PARANOID_CONFIG_DIR);
  if (ret < 0 || (size_t)ret >= sizeof(state->config_dir)) {
    NOX_ERROR(LOG_MOD_MAIN, "config dizin yolu çok uzun");
    return NOX_ERR_CONFIG;
  }

  /* HOME'u realpath ile normalize et, symlink traversal'i engelle */
  char resolved_home[PATH_MAX];
  if (realpath(home, resolved_home) == NULL) {
    NOX_ERROR(LOG_MOD_MAIN, "HOME dizini resolve edilemedi: %s", strerror(errno));
    return NOX_ERR_CONFIG;
  }
  ret = snprintf(state->config_dir, sizeof(state->config_dir), "%s/%s",
                 resolved_home, PARANOID_CONFIG_DIR);
  if (ret < 0 || (size_t)ret >= sizeof(state->config_dir)) {
    NOX_ERROR(LOG_MOD_MAIN, "config dizin yolu çok uzun");
    return NOX_ERR_CONFIG;
  }

  /*
   * Alt dosya yolları config_dir + "/identity.key" (en uzun: 13 char).
   * config_dir 498 byte'tan uzunsa alt yollar sığmaz.
   */
  size_t dir_len = strlen(state->config_dir);
  if (dir_len + 14 >= sizeof(state->identity_path)) {
    NOX_ERROR(LOG_MOD_MAIN, "config dizin yolu çok uzun");
    return NOX_ERR_CONFIG;
  }

  /* identity.key yolu — taşma yukarıda kontrol edildi */
  memcpy(state->identity_path, state->config_dir, dir_len);
  memcpy(state->identity_path + dir_len, "/identity.key", 14);

  /* contacts.db yolu */
  memcpy(state->contacts_path, state->config_dir, dir_len);
  memcpy(state->contacts_path + dir_len, "/contacts.db", 13);

  /* downloads dizini yolu */
  memcpy(state->downloads_dir, state->config_dir, dir_len);
  memcpy(state->downloads_dir + dir_len, "/downloads", 11);

  state->downloads_dir_fd = -1;

  return NOX_OK;
}

static nox_err_t ensure_config_dir(struct app_state *state) {
  struct stat st;

  if (lstat(state->config_dir, &st) == 0) {
    /* Symlink hijacking koruması */
    if (S_ISLNK(st.st_mode)) {
      NOX_ERROR(LOG_MOD_MAIN, "%s bir symlink — config dizini hijack girişimi",
                state->config_dir);
      return NOX_ERR_CONFIG;
    }
    /* Dizin zaten var */
    if (!S_ISDIR(st.st_mode)) {
      NOX_ERROR(LOG_MOD_MAIN, "%s bir dizin değil", state->config_dir);
      return NOX_ERR_CONFIG;
    }
    NOX_INFO(LOG_MOD_MAIN, "config dizini mevcut: %s", state->config_dir);
  } else {
    /* İlk çalıştırma — dizin oluştur */
    NOX_INFO(LOG_MOD_MAIN, "ilk çalıştırma tespit edildi");

    if (mkdir(state->config_dir, 0700) != 0) {
      /* Üst dizin (.config) olmayabilir — onu da oluştur */
      const char *home = getenv("HOME");
      if (!home || home[0] == '\0') {
        struct passwd *pw = getpwuid(getuid());
        home = pw ? pw->pw_dir : "";
      }
      
      char parent[NOX_PATH_MAX];
      int r = snprintf(parent, sizeof(parent), "%s/.config", home);
      if (r < 0 || (size_t)r >= sizeof(parent)) {
        NOX_ERROR(LOG_MOD_MAIN, "parent dizin yolu çok uzun veya hatalı");
        return NOX_ERR_CONFIG;
      }
      /* Q3 Şık C: parent creation TOCTOU low-risk — ilk çalıştırmada bir kere,
       * sonrası EEXIST; asıl pin open(O_NOFOLLOW) sonrası doğrulanır (328) */
      mkdir(parent, 0700); /* zaten varsa hata önemsiz */

      if (mkdir(state->config_dir, 0700) != 0) {
        NOX_ERROR(LOG_MOD_MAIN, "config dizini oluşturulamadı: %s",
                  strerror(errno));
        return NOX_ERR_CONFIG;
      }
    }
    NOX_INFO(LOG_MOD_MAIN, "config dizini oluşturuldu: %s", state->config_dir);
  }

  /* config_dir fd'yi önce pinle — downloads oluşturma dahil tüm alt I/O bu fd üzerinden */
  state->config_dir_fd = open(state->config_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (state->config_dir_fd < 0) {
    NOX_ERROR(LOG_MOD_MAIN, "config dizini fd açılamadı: %s", strerror(errno));
    return NOX_ERR_CONFIG;
  }

  /* downloads — mkdirat + openat ile TOCTOU'suz (crypt pattern) */
  if (mkdirat(state->config_dir_fd, "downloads", 0700) != 0 && errno != EEXIST) {
    NOX_ERROR(LOG_MOD_MAIN, "downloads dizini oluşturulamadı: %s", strerror(errno));
    close(state->config_dir_fd);
    state->config_dir_fd = -1;
    return NOX_ERR_CONFIG;
  }
  
  /* CodeQL #14 cpp/path-injection: downloads_dir config_dir + "/downloads" */
  assert(strncmp(state->downloads_dir, state->config_dir, strlen(state->config_dir)) == 0);
  if (strncmp(state->downloads_dir, state->config_dir, strlen(state->config_dir)) != 0) {
    NOX_ERROR(LOG_MOD_MAIN, "downloads_dir config_dir altında değil — yapılandırma hatası");
    close(state->config_dir_fd);
    state->config_dir_fd = -1;
    return NOX_ERR_CONFIG;
  }
  state->downloads_dir_fd = openat(state->config_dir_fd, "downloads",
                                   O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (state->downloads_dir_fd < 0) {
    NOX_ERROR(LOG_MOD_MAIN, "downloads dizini açılamadı: %s", strerror(errno));
    close(state->config_dir_fd);
    state->config_dir_fd = -1;
    return NOX_ERR_CONFIG;
  }

  /*
   * first_run: identity.key dosyasına bak, dizine DEĞİL.
   * fd üzerinden fstatat — string stat TOCTOU'su kapalı (crypt pattern).
   *
   * Edge case'ler:
   *   - Dizin var ama identity.key yok (yarıda kesilmiş init)
   *     → first_run = true → yeniden üret
   *   - Dizin var + identity.key var
   *     → first_run = false → yükle
   *   - salt var ama identity.key yok
   *     → salt yeniden üretilir (idempotent), identity de üretilir
   */
  if (fstatat(state->config_dir_fd, "identity.key", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
    state->first_run = false;
    NOX_INFO(LOG_MOD_MAIN, "mevcut identity.key bulundu");
  } else {
    state->first_run = true;
    NOX_INFO(LOG_MOD_MAIN, "identity.key bulunamadı — ilk çalıştırma modu");
  }

  return NOX_OK;
}

/* validate_pin() — log.c'de tanımlı, common.h'de prototipi var */

/* ================================================================
 * PIN OKUMA — echo kapalı, güvenli
 *
 * Terminal echo'su kapatılır → PIN ekranda görünmez.
 * Interrupt gelirse echo geri açılır (cleanup).
 * ================================================================ */
/* K-7 FIX: byte-by-byte read — stdio katmanı tamamen devre dışı. glibc'nin
 * BUFSIZ heap tamponu hiç oluşmaz; kernel read() doğrudan arayanın
 * sodium_malloc sayfasına yazar (guard page + mlock). Kısmi read imkânsız
 * (1 byte'lık çağrılar), EINTR'da retry, cap dolduysa truncation bildirilir.
 * Dönüş: 0 = tam satır veya EOF'ta okunan kısmi satır (NUL-terminated,
 * \r\n strip'li); -1 = boş EOF, hata veya truncation. */
static int read_line_secure(char *buf, size_t cap) {
  size_t n = 0;
  while (n + 1 < cap) {
    char c;
    ssize_t r = read(STDIN_FILENO, &c, 1);
    if (r < 0) {
      if (errno == EINTR) continue; /* K-2: sigchld handler errno'yu korur */
      sodium_memzero(buf, n);
      return -1;
    }
    if (r == 0) { /* EOF — kalanları satır say */
      if (n == 0) { sodium_memzero(buf, cap); return -1; }
      buf[n] = '\0';
      return 0;
    }
    if (c == '\n') {
      buf[n] = '\0';
      if (n > 0 && buf[n - 1] == '\r') buf[n - 1] = '\0'; /* \r\n strip */
      return 0;
    }
    buf[n++] = c;
  }
  /* Truncation: cap-1 karakter doldu, \n yok → PIN kesildi */
  sodium_memzero(buf, cap);
  return -1;
}

static nox_err_t read_pin(char *pin_buf, size_t buf_size, bool confirm) {
  struct termios old_term;
  bool is_terminal = (tcgetattr(STDIN_FILENO, &old_term) == 0);

  if (is_terminal) {
    /* Terminal modu — echo kapat, canonical aç.
     * setup_terminal() ICANON kapatmıştı (raw): backspace/erase satır
     * düzenleyici tarafından işlenmezdi ve PIN'e 0x7f karakteri girer,
     * "geçersiz PIN"e yol açardı. ICANON geri açılınca terminal kendi
     * silme/düzenleme özelliklerini çalıştırır. */
    struct termios new_term = old_term;
    new_term.c_lflag &= ~((tcflag_t)ECHO);
    new_term.c_lflag |= ICANON;
    tcsetattr(STDIN_FILENO, TCSANOW, &new_term);
  } else {
    NOX_DEBUG(LOG_MOD_MAIN, "stdin terminal değil — pipe modu");
  }

  fprintf(stderr, "[%s] PIN: ", PARANOID_APP_NAME);
  fflush(stderr);

  /* PIN oku — doğrudan read() syscall'ı, stdio yok */
  if (read_line_secure(pin_buf, buf_size) != 0) {
    if (is_terminal)
      tcsetattr(STDIN_FILENO, TCSANOW, &old_term);
    fprintf(stderr, "\n");
    return NOX_ERR_PIN;
  }
  fprintf(stderr, "\n");

  size_t len = strlen(pin_buf);

  /* Doğrulama — test edilebilir fonksiyon */
  nox_err_t err = validate_pin(pin_buf, len);
  if (err != NOX_OK) {
    if (is_terminal)
      tcsetattr(STDIN_FILENO, TCSANOW, &old_term);
    sodium_memzero(pin_buf, buf_size);
    return err;
  }

  /* İlk çalıştırmada onay iste */
  if (confirm) {
    /* K-7: onay PIN'i de mlock'lu heap'te — stack'te plaintext kalmasın */
    char *confirm_buf = sodium_malloc(NOX_PIN_MAX_LEN + 2);
    if (!confirm_buf) {
      if (is_terminal)
        tcsetattr(STDIN_FILENO, TCSANOW, &old_term);
      sodium_memzero(pin_buf, buf_size);
      return NOX_ERR_PIN;
    }

    fprintf(stderr, "[%s] PIN tekrar: ", PARANOID_APP_NAME);
    fflush(stderr);

    if (read_line_secure(confirm_buf, NOX_PIN_MAX_LEN + 2) != 0) {
      if (is_terminal)
        tcsetattr(STDIN_FILENO, TCSANOW, &old_term);
      sodium_free(confirm_buf);
      sodium_memzero(pin_buf, buf_size);
      fprintf(stderr, "\n");
      return NOX_ERR_PIN;
    }
    fprintf(stderr, "\n");

    /*
     * Sabit zamanlı karşılaştırma — her iki PIN'i de
     * buf_size kadar karşılaştır (uzunluk leak'i yok).
     *
     * Önce her ikisini de aynı boyutta buffer'a kopyala,
     * sonra sodium_memcmp ile karşılaştır.
     */
    char pad_a[NOX_PIN_MAX_LEN + 2];
    char pad_b[NOX_PIN_MAX_LEN + 2];
    sodium_memzero(pad_a, sizeof(pad_a));
    sodium_memzero(pad_b, sizeof(pad_b));
    memcpy(pad_a, pin_buf, len);
    memcpy(pad_b, confirm_buf, strlen(confirm_buf));

    int match = sodium_memcmp(pad_a, pad_b, sizeof(pad_a));

    sodium_memzero(pad_a, sizeof(pad_a));
    sodium_memzero(pad_b, sizeof(pad_b));
    sodium_free(confirm_buf); /* sodium_free otomatik wipe eder */

    if (match != 0) {
      if (is_terminal)
        tcsetattr(STDIN_FILENO, TCSANOW, &old_term);
      NOX_ERROR(LOG_MOD_MAIN, "PIN'ler eşleşmiyor");
      sodium_memzero(pin_buf, buf_size);
      return NOX_ERR_PIN;
    }
  }

  /* Terminal ayarlarını geri yükle */
  if (is_terminal)
    tcsetattr(STDIN_FILENO, TCSANOW, &old_term);

  return NOX_OK;
}

/* ================================================================
 * CLEANUP — Güvenli çıkış
 * ================================================================ */
static void cleanup(struct app_state *state) {
#ifndef DEBUG
  /* Release: Terminal scrollback'i hemen sil — session/chat
   * mesajları scrollback buffer'da kalmasın (OPSAFE). */
  fprintf(stderr, "\033[2J\033[3J\033[H");
  fflush(stderr);
#endif

  NOX_INFO(LOG_MOD_MAIN, "temizlik başlıyor...");
  /* Linenoise editör — raw mode geri + ln_buf zeroize (Faz E).
   * restore_terminal'den ÖNCE: deinit termios'a dokunur, restore
   * terminal modunu son kez yazar (F-6 sıralama düzeltmesi). */
  ln_edit_deinit(state);
  tui_shutdown();
  /* Dispatch ANSI'ye dönsün (commit 4): bugünkü `tui_is_active()`
   * kontrolü kapanış sonrası çizimlerin ANSI yoluna dönmesini
   * sağlıyordu — registration'ın karşılığı bu. */
  frontend_reset();
  restore_terminal();

  if (!state->ghost_mode) {
    db_close();
  }

  /* Key materyali — arena'da yaşar, arena_destroy sıfırlar */
  state->master_key = NULL;
  state->db_key = NULL;
  state->session_key = NULL;

  /* H-1/H-2: onion seed — arena DIŞI sodium_malloc (mlock+guard page).
   * sodium_free wipe + munlock + guard page iadesi yapar. */
  if (state->my_onion_seed) {
    sodium_free(state->my_onion_seed);
    state->my_onion_seed = NULL;
  }

  /* Dosya transferi temizliği — peers CANLIYKEN yapılmalı:
   * tx_file.active/rx_file.active state'leri okunur; sonraki peer
   * loop'u state'leri sıfırlar (memzero). Bu sıra bozulursa yarım
   * .part dosyaları diske sızabilir (K-3). FD'ler kapanır, yarım
   * dosyalar silinir, plain_buf sodium_free edilir. */
  file_transfer_cleanup(state);

  /* Tüm peer session'ları temizle */
  for (unsigned i = 0; i < NOX_MAX_PEERS; i++) {
    struct peer_session *ps = &state->peers[i];
    if (ps->fd >= 0 || ps->session || ps->hs) {
      sm_dispatch(ps, state, EV_PEER_DISCONNECTED);
    }
    /* Manuel temizlik — sm_dispatch başarısız olursa bile fd kapat */
    if (ps->fd >= 0) {
      epoll_remove_fd(state->epoll_fd, ps->fd);
      close(ps->fd);
    }
    sodium_memzero(ps, sizeof(*ps));
    ps->fd = -1;
  }

  /* Secure arena — explicit_bzero + munmap */
  arena_destroy(&state->arena);

  /* Async stdin buffer scrubbing and free */
  if (state->stdin_buf) {
    sodium_memzero(state->stdin_buf, state->stdin_cap);
    sodium_free(state->stdin_buf);
    state->stdin_buf = NULL;
    state->stdin_len = 0;
    state->stdin_cap = 0;
  }

  /* Tor — temiz kapanma (SIGNAL SHUTDOWN + waitpid) */
  tor_shutdown(state);

  /* File descriptor'ları kapat — tor_shutdown SONRASINDA
   * (Tor process'i zaten sonlandırıldı, socket artık kullanılmıyor) */
  if (state->listen_fd >= 0) {
    close(state->listen_fd);
    state->listen_fd = -1;
  }
  /* UNIX socket dosyalarını temizle (tor_data_dir zaten silindi,
   * ama double-check: unlink başarısızlığı ENOENT ise zararsız) */
  if (state->listen_path[0] != '\0') {
    unlink(state->listen_path);
    state->listen_path[0] = '\0';
  }
  if (state->socks_path[0] != '\0') {
    unlink(state->socks_path);
    state->socks_path[0] = '\0';
  }
  if (state->peer_fd >= 0) {
    close(state->peer_fd);
    state->peer_fd = -1;
  }
  if (state->epoll_fd >= 0) {
    close(state->epoll_fd);
    state->epoll_fd = -1;
  }
  if (state->downloads_dir_fd >= 0) {
    close(state->downloads_dir_fd);
    state->downloads_dir_fd = -1;
  }
  if (state->tor_data_fd >= 0) {
    close(state->tor_data_fd);
    state->tor_data_fd = -1;
  }
  if (state->config_dir_fd >= 0) {
    close(state->config_dir_fd);
    state->config_dir_fd = -1;
  }

  NOX_INFO(LOG_MOD_MAIN, "temizlik tamamlandı");
}



/* ================================================================
 * TRANSPORT SEÇİMİ — Pluggable Transport (Faz 6.2)
 * ================================================================ */
static void prompt_transport_selection(struct app_state *state) {
    /* Terminal raw modda olduğundan (setup_terminal: ECHO+ICANON kapalı)
     * seçim/bridge girişinde harfler görünmez ve backspace çalışmaz.
     * Burada geçici olarak ECHO+ICANON açılır — CLI sonrası yine raw kalır. */
    struct termios saved_term;
    bool tty = (tcgetattr(STDIN_FILENO, &saved_term) == 0);
    if (tty) {
      struct termios sel_term = saved_term;
      sel_term.c_lflag |= ((tcflag_t)(ECHO | ICANON));
      tcsetattr(STDIN_FILENO, TCSANOW, &sel_term);
    }

    fprintf(stderr, "\n[?] Bağlantı yöntemi seçin:\n"
                    "    [D] Direct (Doğrudan Tor bağlantısı)\n"
                    "    [S] Snowflake (Sansür delme - WebRTC)\n"
                    "    [O] OBFS4 (Sansür delme - Gizlenmiş Köprü)\n"
                    "Seçiminiz [D/S/O] (Varsayılan: D): ");
    fflush(stderr);

    char choice[16];
    if (fgets(choice, sizeof(choice), stdin) == NULL) {
      state->transport_type = TRANSPORT_DIRECT;
      return;
    }

    /* Strip newline/whitespaces */
    char c = 'D';
    for (int i = 0; choice[i] != '\0'; i++) {
      if (choice[i] != ' ' && choice[i] != '\t' && choice[i] != '\n' &&
          choice[i] != '\r') {
        c = choice[i];
        break;
      }
    }

    if (c == 's' || c == 'S') {
      state->transport_type = TRANSPORT_SNOWFLAKE;
      /* Binary varlığını denetle */
      if (access("/usr/bin/snowflake-client", X_OK) != 0 &&
          access("/usr/local/bin/snowflake-client", X_OK) != 0) {
        NOX_WARN(LOG_MOD_TOR,
                 "snowflake-client belirtilen yollarda bulunamadı "
                 "(/usr/bin/snowflake-client). Bağlantı başarısız olabilir.");
      }
    } else if (c == 'o' || c == 'O') {
      state->transport_type = TRANSPORT_OBFS4;
      /* Binary varlığını denetle */
      if (access("/usr/bin/obfs4proxy", X_OK) != 0 &&
          access("/usr/local/bin/obfs4proxy", X_OK) != 0) {
        NOX_WARN(LOG_MOD_TOR,
                 "obfs4proxy belirtilen yollarda bulunamadı "
                 "(/usr/bin/obfs4proxy). Bağlantı başarısız olabilir.");
      }

      fprintf(stderr, "[?] OBFS4 Köprü satırını girin (Yerleşik köprüler için "
                      "boş bırakın):\n> ");
      fflush(stderr);

      memset(state->obfs4_bridge_line, 0, sizeof(state->obfs4_bridge_line));
      if (fgets(state->obfs4_bridge_line, sizeof(state->obfs4_bridge_line),
                stdin) != NULL) {
        /* Trim trailing newline and spaces */
        size_t len = strlen(state->obfs4_bridge_line);
        while (len > 0 && (state->obfs4_bridge_line[len - 1] == '\n' ||
                           state->obfs4_bridge_line[len - 1] == '\r' ||
                           state->obfs4_bridge_line[len - 1] == ' ' ||
                           state->obfs4_bridge_line[len - 1] == '\t')) {
          state->obfs4_bridge_line[len - 1] = '\0';
          len--;
        }

        /* Sanitize input: no control characters, printable ASCII only */
        for (size_t i = 0; i < len; i++) {
          char ch = state->obfs4_bridge_line[i];
          if (ch < 32 || ch > 126) {
            fprintf(stderr, "[!] HATA: Geçersiz karakterler tespit edildi. "
                            "Yerleşik köprülere dönülüyor.\n");
            memset(state->obfs4_bridge_line, 0,
                   sizeof(state->obfs4_bridge_line));
            break;
          }
        }
      }
    } else {
      state->transport_type = TRANSPORT_DIRECT;
    }

    /* Raw moda geri dön — TUI kendi çizimine geçecek */
    if (tty)
      tcsetattr(STDIN_FILENO, TCSANOW, &saved_term);
  }

  /* ================================================================
   * ANA GİRİŞ NOKTASI
   * ================================================================ */

  /* Honeypot scattered allocation: 0-3 rastgele sahte key yerleştirir.
   * Arena layout'u her çalıştırmada farklı olur → saldırgan tahmin edemez. */
  static void scatter_honeypots(struct secure_arena *a, size_t min, size_t max) {
    size_t count = min + randombytes_uniform((unsigned int)(max - min + 1));
    for (size_t i = 0; i < count; i++)
      arena_alloc_canary(a, NOX_KEY_LEN);
  }

int main(int argc, char *argv[]) {
    (void)argc;
    (void)argv;

    /* Struct'ı sıfırla — static: stack overflow riskini ortadan kaldırır
     * {0} → .bss (binary'de yer kaplamaz, runtime'da otomatik sıfırlanır) */
    static struct app_state state = {0};

    /* Default değerler — runtime'da ayarlanır */
    state.tor_ctrl_fd = -1;
    state.epoll_fd = -1;
    state.listen_fd = -1;
    state.peer_fd = -1;
    state.config_dir_fd = -1;
    state.downloads_dir_fd = -1;
    state.tor_data_fd = -1;
    state.running = true;
    state.peer_state = ST_IDLE;
    state.active_peer_idx = -1;
    for (unsigned i = 0; i < NOX_MAX_PEERS; i++) {
        state.peers[i].fd = -1;
        state.peers[i].tofu_peer_fd = -1;
    }

    nox_err_t err;

    /* ── 0. Komut satırı argümanları ───────────────────── */
    bool ghost_mode = false;
    bool allow_unsandboxed_fs = false;
    bool require_landlock_resolve_unix = false;
    for (int i = 1; i < argc; i++) {
      if (strcmp(argv[i], "--ghost") == 0 || strcmp(argv[i], "-ghost") == 0) {
        ghost_mode = true;
      } else if (strcmp(argv[i], "--allow-unsandboxed-fs") == 0) {
        allow_unsandboxed_fs = true;
      } else if (strcmp(argv[i], "--require-landlock-resolve-unix") == 0) {
        require_landlock_resolve_unix = true;
      }
    }
    state.ghost_mode = ghost_mode;
    state.allow_unsandboxed_fs = allow_unsandboxed_fs;
    state.require_landlock_resolve_unix = require_landlock_resolve_unix;

    if (argc >= 2 && strcmp(argv[1], "--full_cleankeys") == 0) {
      /*
       * Hesap silme — tüm key materyalini güvenli şekilde yok et.
       *
       * 1. Config yollarını çöz
       * 2. Her dosyayı sıfırla (overwrite) + sil
       * 3. Dizini kaldır
       */
      err = resolve_config_paths(&state);
      if (err != NOX_OK) {
        fprintf(stderr, "[!] config yolları çözülemedi\n");
        return 1;
      }

      /* Güvenli silme — fd üzerinden (crypt pattern), string TOCTOU kapalı */
      size_t dir_len = strlen(state.config_dir);
      if (dir_len + 14 >= NOX_PATH_MAX) {
        fprintf(stderr, "[!] config yolu çok uzun\n");
        return 1;
      }

      /* config_dir'i pinle */
      int cfg_fd = open(state.config_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
      if (cfg_fd < 0) {
        NOX_WARN(LOG_MOD_MAIN, "config dizini açılamadı (pinleme yok): %s", strerror(errno));
      }

      const char *basenames[] = {"identity.key", "salt", "contacts.db", "onion.key", NULL};

      int wiped = 0;
      for (int i = 0; basenames[i] != NULL; i++) {
        const char *bn = basenames[i];
        struct stat st;
        int sret = (cfg_fd >= 0)
            ? fstatat(cfg_fd, bn, &st, AT_SYMLINK_NOFOLLOW)
            : -1;
        if (sret != 0) {
          /* fd yoksa veya dosya yoksa fallback string check (log için) */
          char tmp_path[NOX_PATH_MAX];
          int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/%s", state.config_dir, bn);
          if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) continue;
          if (stat(tmp_path, &st) != 0) continue;
        } else {
          if (!S_ISREG(st.st_mode)) continue;
        }

        /* Sıfırlarla üzerine yaz — openat ile TOCTOU'suz */
        int fd = (cfg_fd >= 0)
            ? openat(cfg_fd, bn, O_WRONLY | O_CLOEXEC | O_NOFOLLOW)
            : -1;
        if (fd >= 0) {
          uint8_t zeros[256];
          sodium_memzero(zeros, sizeof(zeros));
          off_t remaining = st.st_size;
          while (remaining > 0) {
            size_t chunk = (size_t)remaining < sizeof(zeros) ? (size_t)remaining
                                                             : sizeof(zeros);
            if (write(fd, zeros, chunk) <= 0)
              break;
            remaining -= (off_t)chunk;
          }
          fsync(fd);
          close(fd);
        }

        /* Sil — unlinkat */
        int uret = (cfg_fd >= 0) ? unlinkat(cfg_fd, bn, 0) : -1;
        if (uret == 0) {
          fprintf(stderr, "[*] silindi: %s/%s\n", state.config_dir, bn);
          wiped++;
        } else if (cfg_fd < 0) {
          char tmp_path[NOX_PATH_MAX];
          size_t dlen = strlen(state.config_dir);
          size_t blen = strlen(bn);
          if (dlen + 1 + blen < sizeof(tmp_path)) {
            memcpy(tmp_path, state.config_dir, dlen);
            tmp_path[dlen] = '/';
            memcpy(tmp_path + dlen + 1, bn, blen + 1);
            if (unlink(tmp_path) == 0) {
              fprintf(stderr, "[*] silindi: %s\n", tmp_path);
              wiped++;
            }
          }
        }
        /* contacts.db WAL/SHM yan dosyaları da temizle */
        if (strcmp(bn, "contacts.db") == 0 && cfg_fd >= 0) {
          unlinkat(cfg_fd, "contacts.db-wal", 0);
          unlinkat(cfg_fd, "contacts.db-shm", 0);
        }
      }
      if (cfg_fd >= 0) close(cfg_fd);

      /* Dizini kaldır */
      if (rmdir(state.config_dir) == 0) {
        fprintf(stderr, "[*] dizin kaldırıldı: %s\n", state.config_dir);
      }

      fprintf(stderr,
              "\n[✓] %d dosya güvenli şekilde silindi.\n"
              "[!] Tüm key materyali yok edildi. Geri alınamaz.\n",
              wiped);
      return 0;
    }

    /* ── 1. Log sistemi ────────────────────────────────── */
    NOX_INFO(LOG_MOD_MAIN, "%s v%s başlatılıyor", PARANOID_APP_NAME,
             PARANOID_VERSION);
#if defined(NOX_PLATFORM_ANDROID)
    /* DİKKAT — Android profili sertleştirme kaybı, açılışta bir kez görünür. */
    NOX_WARN(LOG_MOD_HARD,
             "DİKKAT: Android build x86 CET-SS/IBT kilidi ve Landlock ve uygulama seccomp YOK"
             "Strub/hardbool gibi GCC sertleştirmeleri olmayabilir");
#endif

     /* ── tzset() — en başta, sandbox'tan ÖNCE ──────────────────
     * localtime_r() ilk çağrısında /etc/localtime'i açabilir. Bu, Landlock
     * veya seccomp stage 3 yüklendikten SONRA yapılırsa sessizce UTC'ye
     * düşebilir veya EACCES alabilir. tzset() erken çağrılırsa zaman dilimi
     * önceden çözümlenir ve sonraki sandbox kısıtlamalarından etkilenmez.
     * Not: mevcut kodda ilk NOX_INFO (tzset'ten önce) timestamp kullanır;
     * kural gereği tzset ilk log çağrısının önüne taşınmalıdır. */
    tzset();

    /* ── 2. Signal handler'lar ─────────────────────────── */
    setup_signal_handlers();
    setup_terminal();
    atexit(restore_terminal);

    /* ── 3. libsodium init ─────────────────────────────── */
    if (sodium_init() < 0) {
      NOX_FATAL(LOG_MOD_MAIN, "libsodium başlatılamadı");
      return 1;
    }
    NOX_INFO(LOG_MOD_MAIN, "libsodium başlatıldı");

    /* ── 4. CPU yetenek kontrolü ───────────────────────── */
#if defined(NOX_NO_X86_ASM)
    NOX_INFO(LOG_MOD_HARD,
             "android: CET/IBT x86 asm devre dışı. Donanım sorgusu atlandı");
#else
    NOX_INFO(LOG_MOD_HARD, "shadow stack (CET-SS): %s",
             cpu_has_shstk() ? "destekleniyor" : "desteklenmiyor");
    NOX_INFO(LOG_MOD_HARD, "IBT (CET-IBT): %s",
             cpu_has_ibt() ? "destekleniyor" : "desteklenmiyor");
#endif

#if defined(NDEBUG) && !defined(NOX_NO_X86_ASM)
    /* ── 4b. CET-SS kilidi + self-test ──────────────────────
     * Adım 4'ün raporundan hemen sonra, PIN'den ÖNCE (5/6):
     * self-test fork() yapar — key materyali henüz yok.
     * Mantık, Referans/ASSUMPTION/INVARIANT ve exit protokolü:
     * bkz. src/cet_shstk.c */
    {
      cet_ss_state cet = cet_ss_lock_and_verify();

      if (cet == CET_SS_BROKEN) {
        NOX_FATAL(LOG_MOD_HARD,
                  "CET-SS self-test: destek varsayılıyor ama doğrulanamadı "
                  "(aktiflik/kilit/enforcement tutarsız — strace/gdb ile "
                  "cet_ss_lock_and_verify)");
        return 1;
      }
      if (cet == CET_SS_UNSUPPORTED)
        NOX_WARN(LOG_MOD_HARD,
                 "CET-SS: shadow stack desteklenmiyor — self-test atlandı");
      else if (cet == CET_SS_NOT_ENFORCED)
        NOX_WARN(LOG_MOD_HARD,
                 "CET-SS: shadow stack pasif ama self-test temiz döndü ");
      else
        NOX_INFO(LOG_MOD_HARD,
                 "CET-SS: shadow stack aktif, kilitli — self-test PASS "
                 "(#CP ile engellendi)");
    }
#endif

    /* ── 5. Config dizin ───────────────────────────────── */
    err = resolve_config_paths(&state);
    if (err != NOX_OK) {
      NOX_FATAL(LOG_MOD_MAIN, "config yolları çözülemedi: %s",
                nox_strerror(err));
      return 1;
    }

    err = ensure_config_dir(&state);
    if (err != NOX_OK) {
      NOX_FATAL(LOG_MOD_MAIN, "config dizin hatası: %s", nox_strerror(err));
      return 1;
    }

    /* ── 6. PIN oku ────────────────────────────────────── */
    /* K-7 FIX: sodium_malloc — mlock'lu + guard page'li heap. Eski stack
     * tamponu swap'e/hibernate imajına düşebiliyordu. */
    char *pin_buf = sodium_malloc(NOX_PIN_MAX_LEN + 2);
    if (!pin_buf) {
      NOX_FATAL(LOG_MOD_MAIN, "PIN tamponu ayrılamadı");
      return 1;
    }
    err = read_pin(pin_buf, NOX_PIN_MAX_LEN + 2, state.first_run);
    if (err != NOX_OK) {
      NOX_FATAL(LOG_MOD_MAIN, "PIN hatası: %s", nox_strerror(err));
      sodium_free(pin_buf);
      return 1;
    }

    /* ── 7. RLIMIT_MEMLOCK kontrolü ──────────────────────
     * Arena + sodium_malloc toplamı mevcut kilitten
     * fazlaysa NOX_ERR_LOCKED ile başlattırmıyoruz.
     *
     * sodium_malloc envanteri (32 çağrı — E-3 ölçümü, 2026-08-20):
     *   main.c          4: confirm_buf(453), pin_buf(885), ed_pub/ed_sk(1078-79)
     *   stdin_handler   7: payload(211), ct(264), chunk(265), chunk(320),
     *                      hs(636), stdin_buf(829, pipe), line(917, pipe)
     *   crypto.c        2: sk(511), file_buf(656)
     *   database.c      6: cipher(497/616/731), plain(634/827/943)
     *   noise.c         6: k/ipad/opad(201-03), inner(204), temp_key(285), buf(286)
     *   event_loop.c    4: payload(88), session(212), pt(344), hs(695)
     *   file_transfer.c 2: plain_buf(259), pt(516)
     *   state_machine.c 1: session(379)
     *   +Faz E linenoise: ln_buf(4096, kalıcı), ENTER strdup(4097, geçici),
     *    paste buffer(4097, yalnız paste sırasında)
     *
     * Eşzamanlı tepe (aktif sohbet; session+ln_buf+strdup+payload+ct+chunk
     * +HMAC×4+temp_key+buf) VmLck ile ÖLÇÜLDÜ = 68KB (guard page'ler mlock'a
     * dahil DEĞİL). En kötü durum (+paste buffer 12KB, +hs 8KB) ≈ 88KB.
     * Bütçe 96KB — 64KB eski tahmin YETERSİZDİ (ölçümle revize). */
#define NOX_SODIUM_LOCKED_BUDGET  (96U * 1024U) /* ölçülen tepe 68KB + marj */
    {
      struct rlimit rl;
      if (getrlimit(RLIMIT_MEMLOCK, &rl) == 0) {
        size_t needed = NOX_ARENA_DEFAULT_SIZE + NOX_SODIUM_LOCKED_BUDGET;
        if (rl.rlim_cur < needed) {
          NOX_FATAL(LOG_MOD_MAIN,
                    "RLIMIT_MEMLOCK yetersiz: %lu < %zu byte "
                    "(arena + sodium_heap)",
                    (unsigned long)rl.rlim_cur, needed);
          sodium_free(pin_buf);
          return NOX_ERR_LOCKED;
        }
        NOX_INFO(LOG_MOD_MAIN, "RLIMIT_MEMLOCK: %lu byte (gerekli: %zu)",
                 (unsigned long)rl.rlim_cur, needed);
      }
    }

    /* ── 8. Secure arena init ──────────────────────────── */
    err = arena_init(&state.arena, NOX_ARENA_DEFAULT_SIZE);
    if (err != NOX_OK) {
      NOX_FATAL(LOG_MOD_MAIN, "arena başlatılamadı: %s", nox_strerror(err));
      sodium_free(pin_buf);
      return 1;
    }

    /* (8b kaldırıldı — PR_SET_DUMPABLE + RLIMIT_CORE artık main'den ÖNCE
     * early_hardening_init() constructor'ında set ediliyor; K-7/Y-1 fix.) */

    /* (8c kaldırıldı — CET-SS kilidi + self-test artık 4b'de, PIN'den
     * önce çalışıyor: bkz. src/cet_shstk.c. Eski blok, shstk KAPALıyken
     * bile "AKTİF ve KİLİTLİ" raporlayabiliyordu — yanlış-PASS düzeltildi.) */

    /* ── 8d. CAP_NET_RAW ──────────────────────────────────────
     * K-6 FIX: eski kod olmayan PR_CAPBSET_QUERY sabitini #ifdef'liyordu —
     * blok hiç derlenmiyordu. Doğrusu: PR_CAPBSET_READ 1 döndürürse set'te
     * var, 0 ise yok; PR_CAPBSET_DROP CAP_SETPCAP gerektirir (normal
     * kullanıcıda EPERM). Raw socket engelleme asıl seccomp stage 2'de
     * (AF_PACKET, SOCK_RAW KILL) — bu blok yalnızca root/sudo için ek katman. */
    if (geteuid() == 0) {
      NOX_WARN(LOG_MOD_HARD,
               "PROGRAM ROOT OLARAK ÇALIŞIYOR — güvenlik garantileri kapsam dışı");
    }
    if (prctl(PR_CAPBSET_READ, CAP_NET_RAW, 0, 0, 0) == 1) {
      /* CAP_NET_RAW bounding set'te var → düşürmeyi dene */
      if (prctl(PR_CAPBSET_DROP, CAP_NET_RAW, 0, 0, 0) == 0)
        NOX_INFO(LOG_MOD_HARD, "CAP_NET_RAW düşürüldü");
      /* CAP_SETPCAP yoksa EPERM: normal kullanıcı — sessizce atla */
    }
    /* READ == 0: zaten set dışında — bir şey yapma; -1: EINVAL (imkânsız) */

    /* ── 9. Salt yükle veya oluştur ─────────────────────
     * config_dir_fd → crypto.c'ye geçiyor (fd-only, TOCTOU kapalı):
     * ensure_config_dir'de O_NOFOLLOW ile açılan fd, salt için
     * openat(config_dir_fd, "salt") ile kullanılır. */
    uint8_t salt[NOX_SALT_LEN];
    /* CodeQL #12 cpp/path-injection: config_dir_fd TOCTOU'suz, config_dir log için korunur */
    assert(state.config_dir_fd >= 0);
    err = crypto_load_or_create_salt(salt, state.config_dir_fd);
    if (err != NOX_OK) {
      NOX_FATAL(LOG_MOD_MAIN, "salt hatası: %s", nox_strerror(err));
      sodium_free(pin_buf);
      arena_destroy(&state.arena);
      return 1;
    }

    /* ── 9b. Key derivation: PIN → master_key ─────── */
    scatter_honeypots(&state.arena, 0, 3);
    state.master_key = arena_alloc(&state.arena, NOX_KEY_LEN);
    scatter_honeypots(&state.arena, 0, 3);
    if (!state.master_key) {
      NOX_FATAL(LOG_MOD_MAIN, "arena alloc başarısız (master_key)");
      sodium_free(pin_buf);
      arena_destroy(&state.arena);
      return 1;
    }

    err = crypto_derive_master_key(state.master_key, pin_buf, strlen(pin_buf),
                                   salt);

    /* K-7: derive pin'i sodium_memzero ile sildi (P9) — şimdi heap'i de
     * iade et (sodium_free wipe + munlock + guard page geri verir). */
    sodium_free(pin_buf);
    pin_buf = NULL;

    /* Kontrat: crypto_derive_master_key pin_buf'ı kendi siler (P9). */
    sodium_memzero(salt, sizeof(salt));
    memory_barrier();
    NOX_INFO(LOG_MOD_MAIN, "Salt bellekten silindi");

    if (err != NOX_OK) {
      NOX_FATAL(LOG_MOD_MAIN, "key derivation başarısız: %s",
                nox_strerror(err));
      arena_destroy(&state.arena);
      return 1;
    }

    /* ── 10. Subkey türetimi ─────────────────────────── */
    scatter_honeypots(&state.arena, 0, 3);
    state.db_key = arena_alloc(&state.arena, NOX_KEY_LEN);
    scatter_honeypots(&state.arena, 0, 3);
    uint8_t *identity_unlock = arena_alloc(&state.arena, NOX_KEY_LEN);
    scatter_honeypots(&state.arena, 0, 3);
    state.session_key = arena_alloc(&state.arena, NOX_KEY_LEN);
    scatter_honeypots(&state.arena, 0, 3);

    if (!state.db_key || !identity_unlock || !state.session_key) {
      NOX_FATAL(LOG_MOD_MAIN, "arena alloc başarısız (subkeys)");
      arena_destroy(&state.arena);
      return 1;
    }

    err = crypto_derive_subkeys(state.master_key, state.db_key, identity_unlock,
                                state.session_key);
    if (err != NOX_OK) {
      NOX_FATAL(LOG_MOD_MAIN, "subkey türetimi başarısız: %s",
                nox_strerror(err));
      arena_destroy(&state.arena);
      return 1;
    }

    if (state.ghost_mode) {
      /* Ghost: master_key bundan sonra hiçbir yerde kullanılmıyor (HS
       * artık app-üretim RASTGELE seed kullanır — H-1/H-2, deterministik
       * master_key türetmesi yok) — en erken sil. */
      sodium_memzero(state.master_key, NOX_KEY_LEN);
      memory_barrier();
      state.master_key = NULL;
      NOX_INFO(LOG_MOD_MAIN,
               "MASTER_KEY BELLEKTEN SİLİNDİ (GHOST MOD — SUBKEY'LER YETERLİ)");
    }

    /* ── 11. Identity key yükle, oluştur ve Curve25519'a dönüştür ── */
    scatter_honeypots(&state.arena, 0, 3);
    state.my_static_priv = arena_alloc(&state.arena, NOX_KEY_LEN);
    scatter_honeypots(&state.arena, 0, 3);
    state.my_static_pub = arena_alloc(&state.arena, NOX_KEY_LEN);
    if (!state.my_static_priv || !state.my_static_pub) {
      NOX_FATAL(LOG_MOD_MAIN, "arena alloc başarısız (static keys)");
      arena_destroy(&state.arena);
      return 1;
    }

    /* Geçici Ed25519 tamponları */
    uint8_t *ed_pub = sodium_malloc(32);
    uint8_t *ed_sk = sodium_malloc(64);
    if (!ed_pub || !ed_sk) {
      NOX_FATAL(LOG_MOD_MAIN, "bellek tahsisi başarısız (Ed25519 buffers)");
      sodium_free(ed_pub);
      sodium_free(ed_sk);
      arena_destroy(&state.arena);
      return 1;
    }
    memset(ed_pub, 0, 32);
    memset(ed_sk, 0, 64);

    if (state.first_run) {
      /* İlk çalıştırma: yeni key pair üret ve kaydet
       * config_dir_fd → crypto.c'ye geçiyor (fd-only) */
      err = crypto_generate_identity(state.config_dir_fd, identity_unlock,
                                     ed_pub);
      if (err != NOX_OK) {
        NOX_FATAL(LOG_MOD_MAIN, "identity key üretimi başarısız: %s",
                  nox_strerror(err));
        sodium_free(ed_pub);
        sodium_free(ed_sk);
        arena_destroy(&state.arena);
        return 1;
      }
      NOX_INFO(LOG_MOD_MAIN, "yeni identity key oluşturuldu");
    }

    /* Diskten şifreli anahtarı yükle — fd-only (TOCTOU kapalı) */
    assert(state.config_dir_fd >= 0);
    if (state.config_dir_fd < 0) {
      NOX_ERROR(LOG_MOD_MAIN, "config_dir_fd geçersiz — TOCTOU koruması için fd gerekli");
      return NOX_ERR_CONFIG;
    }
    err = crypto_load_identity(state.config_dir_fd, identity_unlock, ed_sk,
                               ed_pub);
    if (err == NOX_ERR_AUTH) {
      NOX_FATAL(LOG_MOD_MAIN, "yanlış PIN — identity key çözülemedi");
      sodium_free(ed_pub);
      sodium_free(ed_sk);
      arena_destroy(&state.arena);
      return 1;
    }
    if (err != NOX_OK) {
      NOX_FATAL(LOG_MOD_MAIN, "identity key yükleme hatası: %s",
                nox_strerror(err));
      sodium_free(ed_pub);
      sodium_free(ed_sk);
      arena_destroy(&state.arena);
      return 1;
    }
    NOX_INFO(LOG_MOD_MAIN, "identity key yüklendi");

    /* Ed25519 anahtar çiftini Curve25519 (X25519) formatına dönüştür */
    err = crypto_ed25519_to_curve25519(state.my_static_pub,
                                       state.my_static_priv, ed_pub, ed_sk);
    if (err != NOX_OK) {
      NOX_FATAL(LOG_MOD_MAIN, "anahtar dönüştürme başarısız");
      sodium_free(ed_pub);
      sodium_free(ed_sk);
      arena_destroy(&state.arena);
      return 1;
    }

    /* Hassas geçici Ed25519 verileri sıfırla */
    sodium_free(ed_pub);
    sodium_free(ed_sk);
    memory_barrier();

    /*
     * identity_unlock artık gerekli değil — hemen sil.
     * Bu en hassas subkey: identity.key'i açan anahtar.
     */
    sodium_memzero(identity_unlock, NOX_KEY_LEN);
    memory_barrier();
    identity_unlock = NULL;
    NOX_DEBUG(LOG_MOD_MAIN, "identity_unlock bellekten silindi");

/* ── 11b. Seccomp Stage 1 ─────────────────────────
 * Artık __attribute__((constructor)) ile main'den önce yükleniyor.
 * Bak: seccomp_stage1_early() fonksiyonu. */

/* ── 12. Pluggable Transport Seçimi (Faz 6.2) ── */
    prompt_transport_selection(&state);
    if (g_shutdown) {
      cleanup(&state);
      return 0;
    }

    /* SQLite veritabanını başlat — fd pinleme ile dizin hijack kapalı;
     * dosya-inode TOCTOU penceresi için docs/THREAT_MODEL.md §4.9'a bak */
    if (!state.ghost_mode) {
      err = db_init(state.config_dir, state.config_dir_fd, state.db_key);
      if (err != NOX_OK) {
        NOX_FATAL(LOG_MOD_MAIN, "veritabanı başlatılamadı: %s",
                  nox_strerror(err));
        arena_destroy(&state.arena);
        return 1;
      }
    } else {
      NOX_INFO(LOG_MOD_MAIN, "ghost mod aktif — veritabanı başlatılmadı");
    }

    NOX_INFO(LOG_MOD_MAIN, "public key hazır");
    NOX_DEBUG(
        LOG_MOD_MAIN, "arena: %zu byte / %zu KB kullanımda",
        arena_bytes_used(&state.arena),
        (arena_bytes_used(&state.arena) + arena_bytes_free(&state.arena)) /
            1024);

#ifdef DEBUG
    /* ── DEBUG: Noise XX loopback demo (geçici — zincir adımı değil) ── */
    NOX_INFO(LOG_MOD_MAIN, "=== Noise XX loopback demo ===");
    {
      /* Curve25519 keypair'ler — Ed25519 ile karıştırma! */
      uint8_t alice_priv[NOX_KEY_LEN], alice_pub[NOX_KEY_LEN];
      uint8_t bob_priv[NOX_KEY_LEN], bob_pub[NOX_KEY_LEN];
      crypto_box_keypair(alice_pub, alice_priv);
      crypto_box_keypair(bob_pub, bob_priv);

      struct noise_handshake hs_a, hs_b;
      handshake_init(&hs_a, true, alice_priv, alice_pub);
      handshake_init(&hs_b, false, bob_priv, bob_pub);

      uint8_t msg_buf[NOISE_MAX_HANDSHAKE_LEN];
      uint8_t pl_buf[64];
      size_t msg_len, pl_len;

      /* msg0: Alice → Bob */
      msg_len = sizeof(msg_buf);
      handshake_write(&hs_a, NULL, 0, msg_buf, &msg_len);
      NOX_INFO(LOG_MOD_NOISE, "msg0 gönderildi (%zu byte)", msg_len);

      pl_len = sizeof(pl_buf);
      handshake_read(&hs_b, msg_buf, msg_len, pl_buf, sizeof(pl_buf), &pl_len);
      NOX_INFO(LOG_MOD_NOISE, "msg0 alındı");

      /* msg1: Bob → Alice */
      msg_len = sizeof(msg_buf);
      handshake_write(&hs_b, NULL, 0, msg_buf, &msg_len);
      NOX_INFO(LOG_MOD_NOISE, "msg1 gönderildi (%zu byte)", msg_len);

      pl_len = sizeof(pl_buf);
      handshake_read(&hs_a, msg_buf, msg_len, pl_buf, sizeof(pl_buf), &pl_len);
      NOX_INFO(LOG_MOD_NOISE, "msg1 alındı");

      /* msg2: Alice → Bob */
      msg_len = sizeof(msg_buf);
      handshake_write(&hs_a, NULL, 0, msg_buf, &msg_len);
      NOX_INFO(LOG_MOD_NOISE, "msg2 gönderildi (%zu byte)", msg_len);

      pl_len = sizeof(pl_buf);
      handshake_read(&hs_b, msg_buf, msg_len, pl_buf, sizeof(pl_buf), &pl_len);
      NOX_INFO(LOG_MOD_NOISE, "msg2 alındı");

      /* Split → transport */
      struct noise_session sa, sb;
      handshake_split(&hs_a, &sa);
      handshake_split(&hs_b, &sb);

      /* Transport test: Alice → Bob */
      const char *test_msg = "merhaba noise!";
      uint8_t ct[64 + NOX_MAC_LEN];
      uint8_t pt[64];

      /* H2: transport AD zorunlu — demo'da gerçek 13 byte wire header */
      struct frame_header demo_fh = {
          .magic = NOX_FRAME_MAGIC,
          .type = NOX_MSG_TEXT,
          .seq = 0,
          .len = (uint32_t)(strlen(test_msg) + 1 + NOX_MAC_LEN),
      };
      uint8_t demo_ad[FRAME_HEADER_WIRE_SIZE];
      frame_ad(&demo_fh, demo_ad);

      ssize_t ct_len = noise_encrypt(&sa, demo_ad, sizeof(demo_ad),
                                     (const uint8_t *)test_msg,
                                     strlen(test_msg) + 1, ct);
      NOX_INFO(LOG_MOD_NOISE, "şifrelendi: %zd byte", ct_len);

      /* H2 negatif: yanlış AD tag fail etmeli ve nonce'u ilerletmemeli;
       * ardından doğru AD ile aynı ct açılabilmeli. */
      if (ct_len > 0) {
        uint8_t bad_ad[FRAME_HEADER_WIRE_SIZE];
        memcpy(bad_ad, demo_ad, sizeof(bad_ad));
        bad_ad[sizeof(bad_ad) - 1] ^= 0x01;
        ssize_t bad_len = noise_decrypt(&sb, bad_ad, sizeof(bad_ad), ct,
                                        (size_t)ct_len, pt);
        if (bad_len != -1)
          NOX_ERROR(LOG_MOD_NOISE,
                    "H2 negatif test BAŞARISIZ: yanlış AD kabul edildi");
        else
          NOX_INFO(LOG_MOD_NOISE,
                   "H2 negatif test: yanlış AD reddedildi (tag fail)");

        ssize_t pt_len = noise_decrypt(&sb, demo_ad, sizeof(demo_ad), ct,
                                       (size_t)ct_len, pt);
        if (pt_len > 0)
          NOX_INFO(LOG_MOD_NOISE, "çözüldü: \"%s\" (%zd byte)",
                   (const char *)pt, pt_len);
        else
          NOX_ERROR(LOG_MOD_NOISE,
                    "H2 pozitif test BAŞARISIZ: doğru AD reddedildi");
      } else {
        NOX_ERROR(LOG_MOD_NOISE, "transport encrypt BAŞARISIZ: %zd", ct_len);
      }

      /* Temizle */
      sodium_memzero(&sa, sizeof(sa));
      sodium_memzero(&sb, sizeof(sb));
      sodium_memzero(alice_priv, sizeof(alice_priv));
      sodium_memzero(bob_priv, sizeof(bob_priv));
      
    }
    NOX_INFO(LOG_MOD_MAIN, "=== Noise demo tamamlandı ===");
#endif

    /* ── 13. Tor spawn ─────────────────────────────── */
    err = tor_spawn(&state);
    if (err != NOX_OK) {
      if (g_shutdown) goto shutdown_clean;
      NOX_FATAL(LOG_MOD_MAIN, "Tor başlatılamadı: %s", nox_strerror(err));
      cleanup(&state);
      return 1;
    }

    if (g_shutdown) goto shutdown_clean;

    /* ── 13b. TUI init + Seccomp Stage 2 ─────────────
     * tor_spawn() son fork/exec — auth, bootstrap, HS ve listener artık
     * tam blacklist + raw socket engeli altında koşar. TUI init stage 2
     * ÖNCESİ: termbox2/terminfo bazı sistemlerde fork/clone kullanabiliyor. */
    tui_init();
    tui_refresh_all(&state);

    /* ── Frontend registration (commit 4) ────────────
     * Varsayılan zaten ANSI (frontend.c statik init). TUI açıldıysa
     * override: `tui_is_active()` dallanmalarının dispatch karşılığı.
     * Cleanup'ta tui_shutdown() + frontend_reset() ile ANSI'ye dönülür
     * (bugünkü runtime kontrolün birebir karşılığı). */
    if (tui_is_active())
        frontend_register(&fe_tui_ops, NULL);

    /* ── W^X çekirdek desteği: Memory-Deny-Write-Execute (kernel ≥6.3) ──
     * Seccomp W^X kurallarının çekirdek-düzeyi tamamlayıcısı (systemd 254+
     * MemoryDenyWriteExecute için PR_SET_MDWE kullanıyor): W|X mmap ve
     * exec-gain mprotect çekirdek tarafından reddedilir — seccomp kuralı
     * atlasa/eksik kalsa bile ağır. TUI init SONRASI (GL/dlopen penceresi
     * kapandı), stage-2 ÖNCESİ: prctl option filtresi PR_SET_MDWE'yi
     * stage-2'den itibaren KILL eder — tek set noktası burasıdır.
     * Tor çocuğu etkilenmez (zaten spawn edildi; filtreyi de almadı).
     * Eski kernel (EINVAL): geç — seccomp W^X yine aktif. */
    if (prctl(PR_SET_MDWE, (unsigned long)PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) == 0) {
      NOX_INFO(LOG_MOD_MAIN,
               "W^X: PR_SET_MDWE aktif (kernel ≥6.3)");
    } else {
#if defined(NO_SECCOMP)
      NOX_INFO(LOG_MOD_MAIN,
               "W^X: PR_SET_MDWE yok (kernel <6.3? — errno=%d) — "
               "seccomp W^X devre dışı", errno);
#else
      NOX_INFO(LOG_MOD_MAIN,
               "W^X: PR_SET_MDWE yok (kernel <6.3? — errno=%d) — "
               "seccomp W^X devrede", errno);
#endif
    }

#if defined(NOX_PLATFORM_ANDROID)
    NOX_INFO(LOG_MOD_MAIN,
             "android: seccomp stage 2 atlandı — Android kernel/zygote "
             "seccomp'u kullanılıyor");
#elif !defined(NO_SECCOMP)
    if (seccomp_policy_load(2) != NOX_OK) {
      NOX_FATAL(LOG_MOD_MAIN, "seccomp stage 2 yüklenemedi — abort");
      cleanup(&state);
      NOX_EXIT(1);
    }
#endif

    if (g_shutdown) goto shutdown_clean;

    /* ── 14. Tor auth → bootstrap ──────────────────── */
    err = tor_authenticate(state.tor_ctrl_fd, state.tor_data_dir);
    if (err != NOX_OK) {
      if (g_shutdown) goto shutdown_clean;
      NOX_FATAL(LOG_MOD_MAIN, "Tor auth başarısız: %s", nox_strerror(err));
      cleanup(&state);
      NOX_EXIT(1);
    }

    if (g_shutdown) goto shutdown_clean;

    err = tor_wait_bootstrap(state.tor_ctrl_fd, 120);
    if (err != NOX_OK) {
      if (g_shutdown) goto shutdown_clean;
      NOX_FATAL(LOG_MOD_MAIN, "Tor bootstrap başarısız: %s", nox_strerror(err));
      cleanup(&state);
      NOX_EXIT(1);
    }

    if (g_shutdown) goto shutdown_clean;

    /* ── 15. Tek Global Listener + Hidden Service ─── */
    /* Tek onion modeli: tek listener, tek HS, tüm peer'lar buraya bağlanır. */
    {
      err = listener_create(state.tor_data_dir, state.listen_path,
                            &state.listen_fd);
      if (err != NOX_OK) {
        if (g_shutdown) goto shutdown_clean;
        NOX_FATAL(LOG_MOD_MAIN, "listener başarısız: %s", nox_strerror(err));
        cleanup(&state);
        NOX_EXIT(1);
      }

      /* H-1/H-2: onion seed — handshake claim imzasının Ed25519 tohumu.
       * sodium_malloc (mlock + guard page), ARENA DIŞI: arena Tor ölümünde
       * yıkılır ama seed onion kimliğinin özüdür — cleanup'a kadar yaşar
       * (Tor-death yolunda event_loop ayrıca sodium_free eder). */
      state.my_onion_seed = sodium_malloc(32);
      if (!state.my_onion_seed) {
        NOX_FATAL(LOG_MOD_MAIN, "bellek tahsisi başarısız (onion seed)");
        cleanup(&state);
        NOX_EXIT(1);
      }
      sodium_memzero(state.my_onion_seed, 32);

      /* HS — ghost: app-üretim RASTGELE seed (her açılışta farklı adres,
       * seed sadece bellekte). Normal: master_key'den deterministik
       * türetme (her açılışta AYNI adres, onion.key dosyası YOK). */
      if (state.ghost_mode) {
        NOX_DEBUG(LOG_MOD_MAIN,
                  "ghost mod — rastgele onion seed app'de üretildi (H-1/H-2)");
        err = tor_create_new_hs(state.tor_ctrl_fd, state.listen_path,
                                state.my_onion_seed,
                                state.onion_addr, sizeof(state.onion_addr));
        if (err != NOX_OK) {
          if (g_shutdown) goto shutdown_clean;
          NOX_FATAL(LOG_MOD_MAIN, "HS kurulumu başarısız: %s",
                    nox_strerror(err));
          cleanup(&state);
          NOX_EXIT(1);
        }
        NOX_INFO(LOG_MOD_MAIN, "adresiniz (geçici): %s", state.onion_addr);
      } else {
        /* H-1/H-2: seed'i ÖNCE türet — master_key bundan sonra silinecek
         * (aşağıda), crypto_derive_onion_seed KDF-only'dir (Argon2 değil). */
        err = crypto_derive_onion_seed(state.my_onion_seed, state.master_key);
        if (err != NOX_OK) {
          if (g_shutdown) goto shutdown_clean;
          NOX_FATAL(LOG_MOD_MAIN, "onion seed türetme başarısız: %s",
                    nox_strerror(err));
          cleanup(&state);
          NOX_EXIT(1);
        }

        err = tor_create_derived_hs(state.tor_ctrl_fd, state.listen_path,
                                    state.master_key,
                                    state.onion_addr, sizeof(state.onion_addr));
        /* master_key'in SON kullanımı buradaydı — hemen sil (başarı/hata
         * fark etmez; hata yolunda arena_destroy zaten wipe eder) */
        sodium_memzero(state.master_key, NOX_KEY_LEN);
        memory_barrier();
        state.master_key = NULL;
        NOX_INFO(LOG_MOD_MAIN,
                 "MASTER_KEY BELLEKTEN SİLİNDİ (HS KURULUMU TAMAM)");
        if (err != NOX_OK) {
          if (g_shutdown) goto shutdown_clean;
          NOX_FATAL(LOG_MOD_MAIN, "HS kurulumu başarısız: %s",
                    nox_strerror(err));
          cleanup(&state);
          NOX_EXIT(1);
        }
        NOX_INFO(LOG_MOD_MAIN, "adresiniz (kalıcı): %s", state.onion_addr);
      }

      /* H-1/H-2 STARTUP TUTARLILIK KONTROLÜ: seed ↔ onion_addr birebir
       * aynı olmalı (Tor ServiceID = base32(pub(seed) || checksum || 03)).
       * Değilse claim imzası asla doğrulanamaz — başlangıçta reddet
       * (fail-closed), bağlantı kurulmadan önce. */
      {
        uint8_t exp_chk[64], seed_pub[32], addr_pub[32];
        nox_err_t c_err =
            derive_tor_expanded_key(exp_chk, seed_pub, state.my_onion_seed);
        sodium_memzero(exp_chk, sizeof(exp_chk));
        if (c_err == NOX_OK)
          c_err = crypto_onion_pubkey(addr_pub, state.onion_addr);
        bool match = (c_err == NOX_OK) &&
                     (sodium_memcmp(seed_pub, addr_pub, NOX_KEY_LEN) == 0);
        sodium_memzero(seed_pub, sizeof(seed_pub));
        sodium_memzero(addr_pub, sizeof(addr_pub));
        if (!match) {
          NOX_FATAL(LOG_MOD_MAIN,
                    "onion seed ↔ adres tutarsızlığı (H-1/H-2) — reddedildi");
          cleanup(&state);
          NOX_EXIT(1);
        }
        NOX_INFO(LOG_MOD_MAIN, "onion seed ↔ adres tutarlılığı doğrulandı");
      }
    }

    /* F2: HS başarıyla kuruldu ve seed ↔ adres doğrulandı. Artık control
     * fd'ye gerek yok; kapatarak Landlock/seccomp sonrası dönemde
     * authenticate edilmiş Tor kontrol yeteneğini ortadan kaldır.
     * HS Flags=Detach ile kurulduğu için servis yaşamaya devam eder. */
    tor_close_control_fd(&state);

    /* ── 16. epoll event loop ─────────────────────────── */
    err = epoll_setup(&state, state.listen_fd);
    if (err != NOX_OK) {
      if (g_shutdown) goto shutdown_clean;
      NOX_FATAL(LOG_MOD_MAIN, "epoll setup başarısız: %s", nox_strerror(err));
      cleanup(&state);
      NOX_EXIT(1);
    }

    NOX_INFO(LOG_MOD_MAIN, "init tamamlandı — event loop başlıyor");
    NOX_INFO(LOG_MOD_MAIN, "arena: %zu byte / %zu KB kullanımda",
             arena_bytes_used(&state.arena),
             (arena_bytes_used(&state.arena) + arena_bytes_free(&state.arena)) /
                 1024);

    if (g_shutdown) goto shutdown_clean;

    event_loop(&state);

    NOX_INFO(LOG_MOD_MAIN, "shutdown sinyali alındı");

shutdown_clean:
    /* ── Cleanup ───────────────────────────────────────── */
    cleanup(&state);

    NOX_INFO(LOG_MOD_MAIN, "%s kapatıldı", PARANOID_APP_NAME);
    NOX_EXIT(0); /* K-4: her iki build'de _exit — exit() clone SIGSYS */
  }
