/* SPDX-License-Identifier: GPL-3.0-or-later
 * landlock_sandbox.c — Landlock LSM dosya erişim kısıtlaması
 *
 * Erişimi downloads (RW), config (RO), tor_data (silme) ve socks.sock
 * (RESOLVE_UNIX istisnası) ile sınırlar. seccomp'un yapamadığı path-based
 * filtering'i yapar.
 *
 * Kernel 5.13+ gerektirir (Landlock ABI v1+; yeni haklar ABI'ye göre
 * koşullu eklenir, tablo için landlock_sandbox_init'e bak).
 * ABI 4+ ile TCP bind/connect, ABI 10+ ile UDP bind/connect/send
 * tümüyle reddedilir (net-port kuralı yok); parent TCP/UDP kullanmaz,
 * Tor ayrı süreçtir. ABI 6+ ile abstract Unix soketlere connect scope
 * (ABSTRACT_UNIX_SOCKET) ile kısıtlanır; ABI 9+ ile pathname Unix
 * soketlerine connect de kısıtlanır; yalnız Tor'un socks.sock inode'una
 * dosya düzeyinde istisna tanınır.
 * Kernel desteklemiyorsa fail-closed: NOX_ERR_* döner, çağıran
 * (--allow-unsandboxed-fs yoksa) çıkmak zorundadır.
 *
 * Kullanım:
 *   int socks_fd = landlock_open_unix_socket_at(tor_data_fd, "socks.sock");
 *   landlock_sandbox_init(config_dir_fd, downloads_dir_fd, tor_data_fd, socks_fd);
 *   close(socks_fd);
 *   // Bu noktadan sonra sadece downloads_dir (RW) + config_dir (RO)
 *   // + tor_data_dir (silme) altında erişim
 * ================================================================ */
#include "common.h"
#include "landlock_sandbox.h"

#include <errno.h>

/* F5: Saf karar yardımcısı — event_loop'un platformdan bağımsız
 * fail-closed matrisi. Android stub'larında da derlenir. */
nox_ll_fs_policy_t landlock_fs_policy_decide(bool fds_ok,
                                             nox_err_t init_rc,
                                             bool active,
                                             bool allow_unsandboxed) {
    if (!fds_ok)
        return NOX_LL_FS_ABORT;

    if (init_rc == NOX_OK)
        return active ? NOX_LL_FS_RUN : NOX_LL_FS_ABORT;

    if (init_rc == NOX_ERR_LANDLOCK_UNSUPPORTED &&
        !active && allow_unsandboxed)
        return NOX_LL_FS_RUN_UNSANDBOXED;

    /* NOX_ERR_CONFIG veya beklenmeyen hata: bayrak bypass etmez. */
    return NOX_LL_FS_ABORT;
}

/* F5/ABI probe: Landlock syscall hata sınıflandırması.
 * ret >= 0 başarı; ENOSYS/EOPNOTSUPP "kernel/LSM yok"; diğerleri
 * yapılandırma hatası. Saf fonksiyon — testlerde kernel gerekmez. */
nox_ll_syscall_status_t landlock_syscall_status(int ret, int err) {
    if (ret >= 0)
        return NOX_LL_SYSCALL_OK;
    if (err == ENOSYS || err == EOPNOTSUPP)
        return NOX_LL_SYSCALL_UNSUPPORTED;
    return NOX_LL_SYSCALL_CONFIG_ERROR;
}

#ifdef NOX_NO_LANDLOCK

/* Android/arm64: Landlock yok. Android SELinux dosya kısıtları
 * kullanılır; uygulama kendi Landlock katmanını kurmaz. */
int landlock_abi_version(void) {
    errno = ENOSYS;
    return -1;
}

int landlock_open_unix_socket_at(int dirfd, const char *name) {
    (void)dirfd;
    (void)name;
    errno = ENOSYS;
    return -1;
}

nox_err_t landlock_sandbox_init(int config_dir_fd, int downloads_dir_fd,
                                int tor_data_fd, int socks_fd) {
    (void)config_dir_fd;
    (void)downloads_dir_fd;
    (void)tor_data_fd;
    (void)socks_fd;
    NOX_INFO(LOG_MOD_MAIN,
             "android: Landlock yok — SELinux dosya kısıtları kullanılıyor; "
             "Landlock sandbox'ı atlandı");
    return NOX_ERR_LANDLOCK_UNSUPPORTED;
}

nox_hardbool_t landlock_is_available(void) {
    return false;
}

nox_hardbool_t landlock_is_active(void) {
    return false;
}

#else /* !NOX_NO_LANDLOCK */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* ── Landlock syscall wrapper'ları ──
 * syscall() variadic parametreleri long olarak geçer; 32-bit değerlerin
 * (enum, __u32, int) açıkça (long)'a cast edilmesi 64-bit ABI'lerde
 * üst-bit gürültüsünü önler. Çekirdek bu argümanları zaten int/__u32
 * olarak keser (security/landlock/syscalls.c). */
static inline int sys_landlock_create_ruleset(
    const struct nox_ll_ruleset_attr *attr, size_t size, __u32 flags)
{
    return (int)syscall(__NR_landlock_create_ruleset, attr, (long)size,
                        (long)flags);
}

static inline int sys_landlock_add_rule(
    int ruleset_fd, enum landlock_rule_type rule_type,
    const void *rule_attr, __u32 flags)
{
    return (int)syscall(__NR_landlock_add_rule, (long)ruleset_fd,
                        (long)rule_type, rule_attr, (long)flags);
}

static inline int sys_landlock_restrict_self(int ruleset_fd, __u32 flags)
{
    return (int)syscall(__NR_landlock_restrict_self, (long)ruleset_fd,
                        (long)flags);
}

/* ── Landlock ABI versiyonunu kontrol et ── */
int landlock_abi_version(void) {
    int version = sys_landlock_create_ruleset(NULL, 0,
                    LANDLOCK_CREATE_RULESET_VERSION);
    return version;
}

/* ── Pathname Unix soketini dirfd'e göre O_PATH ile aç ve doğrula ──
 * Dizin veya normal dosya kabul edilmez: yanlış fd, Landlock kuralıyla
 * tüm alt ağaca/soket olmayan inode'a hak vermemeli.
 *
 * openat + tek bileşen adı, ara path bileşenlerini (symlink/rename
 * yarışı) devre dışı bırakır. O_NOFOLLOW yalnız son bileşeni korur;
 * bu yüzden name '/' içeremez ve "." / ".." olamaz.
 * st_nlink == 1, aynı UID'deki başka bir soketin hardlink ile
 * içeri alınmasını engeller (Tor kimliği kanıtı değildir). */
int landlock_open_unix_socket_at(int dirfd, const char *name) {
    if (dirfd < 0) {
        errno = EINVAL;
        return -1;
    }
    if (!name || name[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    if (strchr(name, '/') != NULL) {
        errno = EINVAL;
        return -1;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        errno = EINVAL;
        return -1;
    }

    int fd = openat(dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (!S_ISSOCK(st.st_mode)) {
        close(fd);
        errno = ENOTSOCK;
        return -1;
    }
    if (st.st_uid != geteuid()) {
        close(fd);
        errno = EACCES;
        return -1;
    }
    if (st.st_nlink != 1) {
        close(fd);
        errno = EACCES;
        return -1;
    }
    return fd;
}

/* ── Ağ katmanı kapsamı — saf, kernel gerektirmez ──
 * ABI < 4'te TCP, ABI 4-9'da UDP Landlock tarafından kısıtlanamaz;
 * eski header'da LANDLOCK_ACCESS_NET_* makroları hiç yoktur. Çağıran
 * bu sonucu hem handled_access_net'e hem de uyarı/başarı loglarına
 * kaynak olarak kullanır. */
nox_ll_net_rights_t nox_ll_net_rights_for_abi(int abi) {
    nox_ll_net_rights_t r = {
        .handled_net = 0,
        .tcp = false,
        .udp = false,
        .macros_available = false,
    };

#if NOX_LL_NET_RIGHTS_AVAILABLE
    r.macros_available = true;
    if (abi >= 4) {
        r.handled_net |= LANDLOCK_ACCESS_NET_BIND_TCP |
                         LANDLOCK_ACCESS_NET_CONNECT_TCP;
        r.tcp = true;
    }
    if (abi >= 10) {
        r.handled_net |= LANDLOCK_ACCESS_NET_BIND_UDP |
                         LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP;
        r.udp = true;
    }
#else
    (void)abi;
#endif
    return r;
}

/* ================================================================
 * landlock_sandbox_init
 *
 * @config_dir_fd:    config dizinin fd'si — RO (fstat/S_ISDIR/UID doğrulanır)
 * @downloads_dir_fd: downloads dizinin fd'si — RW (fstat/S_ISDIR/UID doğrulanır)
 * @tor_data_fd:      tor_data_<pid> dizinin fd'si — dar silme kuralı
 * @socks_fd:         socks.sock için O_PATH fd (ABI >= 9'da zorunlu)
 *
 * fd = anchor, path'e asla geri dönülmez (TOCTOU kapalı).
 * Sadece downloads (RW) + config (RO) + tor_data (silme) altında erişim
 * verilir; ABI >= 4'te TCP bind/connect, ABI >= 10'da UDP
 * bind/connect/send default-deny'dir (net-port kuralı eklenmez);
 * gelecekte parent'a TCP/UDP eklenirse LANDLOCK_RULE_NET_PORT istisnası
 * gerekir. ABI >= 9'da ayrıca yalnız socks_fd inode'una RESOLVE_UNIX
 * istisnası tanınır.
 *
 * Returns: NOX_OK, NOX_ERR_CONFIG veya NOX_ERR_LANDLOCK_UNSUPPORTED
 * ================================================================ */
static nox_hardbool_t s_landlock_active = 0;

nox_err_t landlock_sandbox_init(int config_dir_fd, int downloads_dir_fd,
                                int tor_data_fd, int socks_fd) {
    /* Her init çağrısı aktiflik bayrağını sıfırlar; başarısız çağrı geride
     * önceki başarılı init'in active=true değerini bırakmamalı. */
    s_landlock_active = false;

    if (config_dir_fd < 0 || downloads_dir_fd < 0 || tor_data_fd < 0) {
        NOX_ERROR(LOG_MOD_MAIN,
                  "landlock: geçersiz dir fd (config=%d, downloads=%d, tor_data=%d)",
                  config_dir_fd, downloads_dir_fd, tor_data_fd);
        return NOX_ERR_CONFIG;
    }

    /* ── config/downloads fd doğrulaması ──
     * Kural anchor'ları yalnız doğrulanmış dizin fd'leri olmalı; dosya veya
     * başka UID'ye ait bir fd tüm ağaca erişim/silme anlamına gelmemeli. */
    {
        struct stat cfg_st;
        if (fstat(config_dir_fd, &cfg_st) != 0) {
            NOX_ERROR(LOG_MOD_MAIN, "landlock: config fd doğrulanamadı (%s)",
                      strerror(errno));
            return NOX_ERR_CONFIG;
        }
        if (!S_ISDIR(cfg_st.st_mode)) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: config fd bir dizin değil (mode=0%o)",
                      cfg_st.st_mode);
            return NOX_ERR_CONFIG;
        }
        if (cfg_st.st_uid != geteuid()) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: config dizini başka UID'ye ait (uid=%u, euid=%u)",
                      (unsigned)cfg_st.st_uid, (unsigned)geteuid());
            return NOX_ERR_CONFIG;
        }
    }
    {
        struct stat dl_st;
        if (fstat(downloads_dir_fd, &dl_st) != 0) {
            NOX_ERROR(LOG_MOD_MAIN, "landlock: downloads fd doğrulanamadı (%s)",
                      strerror(errno));
            return NOX_ERR_CONFIG;
        }
        if (!S_ISDIR(dl_st.st_mode)) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: downloads fd bir dizin değil (mode=0%o)",
                      dl_st.st_mode);
            return NOX_ERR_CONFIG;
        }
        if (dl_st.st_uid != geteuid()) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: downloads dizini başka UID'ye ait (uid=%u, euid=%u)",
                      (unsigned)dl_st.st_uid, (unsigned)geteuid());
            return NOX_ERR_CONFIG;
        }
    }

    /* ── tor_data fd doğrulaması — her ABI'da zorunlu ──
     * Silme kuralı yalnız bu inode'a bağlanır. Yanlış fd (dosya, başka
     * kullanıcı) tüm config ağacına silme hakkı vermemeli. */
    {
        struct stat td_st;
        if (fstat(tor_data_fd, &td_st) != 0) {
            NOX_ERROR(LOG_MOD_MAIN, "landlock: tor_data fd doğrulanamadı (%s)",
                      strerror(errno));
            return NOX_ERR_CONFIG;
        }
        if (!S_ISDIR(td_st.st_mode)) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: tor_data fd bir dizin değil (mode=0%o)",
                      td_st.st_mode);
            return NOX_ERR_CONFIG;
        }
        if (td_st.st_uid != geteuid()) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: tor_data dizini başka UID'ye ait (uid=%u, euid=%u)",
                      (unsigned)td_st.st_uid, (unsigned)geteuid());
            return NOX_ERR_CONFIG;
        }
    }

    /* ABI versiyonunu kontrol et */
    int abi = landlock_abi_version();
    if (abi < 0) {
        int probe_err = errno;
        if (landlock_syscall_status(abi, probe_err) ==
            NOX_LL_SYSCALL_UNSUPPORTED) {
            /* F5: kernel Landlock'u hiç bilmiyor/devre dışı — bu bir
             * yapılandırma hatası değil, "desteklenmiyor"dur. */
            NOX_WARN(LOG_MOD_MAIN,
                     "landlock: desteklenmiyor (abi=%d, errno=%d), "
                     "dosya erişimi KISITLI DEĞİL — seccomp alone yetersiz",
                     abi, probe_err);
            return NOX_ERR_LANDLOCK_UNSUPPORTED;
        }
        NOX_ERROR(LOG_MOD_MAIN,
                  "landlock: ABI sorgusu başarısız (%s) — yapılandırma hatası",
                  strerror(probe_err));
        return NOX_ERR_CONFIG;
    }

    if (abi < 1) {
        NOX_WARN(LOG_MOD_MAIN, "landlock: ABI v1 gerekli (abi=%d), "
                 "dosya erişimi KISITLI DEĞİL — seccomp alone yetersiz", abi);
        return NOX_ERR_LANDLOCK_UNSUPPORTED;
    }

    NOX_INFO(LOG_MOD_MAIN, "landlock: ABI v%d tespit edildi", abi);

    /* ── socks.sock fd doğrulaması (yalnız ABI >= 9) ──
     * ABI < 9'da RESOLVE_UNIX yok; fd gerekmez ve yok sayılır.
     * ABI >= 9'da eksik/yanlış fd fail-closed: aksi halde ya tüm
     * pathname connect'ler EACCES olur ya da kural yanlış inode'a gider. */
    if (abi >= 9) {
        if (socks_fd < 0) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: ABI v%d için socks.sock fd gerekli (fd=%d)",
                      abi, socks_fd);
            return NOX_ERR_CONFIG;
        }
        struct stat socks_st;
        if (fstat(socks_fd, &socks_st) != 0) {
            NOX_ERROR(LOG_MOD_MAIN, "landlock: socks fd doğrulanamadı (%s)",
                      strerror(errno));
            return NOX_ERR_CONFIG;
        }
        if (!S_ISSOCK(socks_st.st_mode)) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: socks fd bir Unix soketi değil (mode=0%o)",
                      socks_st.st_mode);
            return NOX_ERR_CONFIG;
        }
        if (socks_st.st_uid != geteuid()) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: socks soketi başka UID'ye ait (uid=%u, euid=%u)",
                      (unsigned)socks_st.st_uid, (unsigned)geteuid());
            return NOX_ERR_CONFIG;
        }
        if (socks_st.st_nlink != 1) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: socks soketi hardlink'li (nlink=%lu) — "
                      "fail-closed", (unsigned long)socks_st.st_nlink);
            return NOX_ERR_CONFIG;
        }
    }

    /* ── Ruleset oluştur ── */
    /* ABI versiyonuna göre desteklenen hakları koşullu ekle */
    __u64 handled = NOX_LL_BASE_RIGHTS;
    if (abi >= 2) handled |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5) handled |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    if (abi >= 9) handled |= LANDLOCK_ACCESS_FS_RESOLVE_UNIX;

    /* ── Ağ katmanı (TCP ABI >= 4 / Linux 6.7+,
     *                  UDP ABI >= 10 / Linux 7.2+) ──
     * TCP bind+connect ve UDP bind+connect/send handled edilir ama HİÇ
     * net-port kuralı eklenmez: handled olup kuralı olmayan hak
     * default-deny'dir. Parent TCP/UDP kullanmaz (Tor ayrı süreç, IPC
     * AF_UNIX); seccomp socket()'i zaten engelliyor, bu katman sandbox
     * öncesi açılmış fd'lerin sonraki connect/bind/send çağrılarını da
     * kapatır. Gelecekte parent'a TCP/UDP gerekirse LANDLOCK_RULE_NET_PORT
     * ile port istisnası eklenmelidir. */
    nox_ll_net_rights_t net = nox_ll_net_rights_for_abi(abi);
    __u64 handled_net = net.handled_net;
    bool net_warned = false;

    if (!net.macros_available) {
        NOX_WARN(LOG_MOD_MAIN,
                 "landlock: ağ kısıtı yok — header'da LANDLOCK_ACCESS_NET_* "
                 "makroları yok (eski linux/landlock.h), TCP/UDP kısıtlanmıyor");
        net_warned = true;
    } else {
        if (!net.tcp) {
            NOX_WARN(LOG_MOD_MAIN,
                     "landlock: ağ kısıtı yok — ABI v%d < 4, TCP bind/connect "
                     "kısıtlanmıyor (Linux 6.7+ gerekli)", abi);
            net_warned = true;
        }
        if (!net.udp) {
            NOX_WARN(LOG_MOD_MAIN,
                     "landlock: ağ kısıtı yok — ABI v%d < 10, UDP "
                     "bind/connect/send kısıtlanmıyor (Linux 7.2+ gerekli)",
                     abi);
            net_warned = true;
        }
    }
    /* Savunma amaçlı: yukarıdaki dallar kapsanmamış olsa bile
     * handled_net == 0 sessiz kalmamalı. */
    if (!net_warned && handled_net == 0) {
        NOX_WARN(LOG_MOD_MAIN,
                 "landlock: ağ kısıtı yok — handled_net=0x%016llx",
                 (unsigned long long)handled_net);
    }

    /* C-2: ABI < 3'te Landlock TRUNCATE hakkını tanımıyor; hak handled
     * maskesinden düşer ama truncate gerçekten kısıtlanmaz. Degraded
     * modu sessizce geçme — release'te tek satır, DEBUG'da ayrıntı
     * satırı (handled=...) ile birlikte görünür. */
    if (abi < 3) {
        NOX_WARN(LOG_MOD_MAIN,
                 "landlock: ABI v%d < 3 — TRUNCATE kısıtlanamıyor "
                 "(degraded mod: truncate serbest, Linux 6.2+ gerekli)", abi);
    }
    if (abi < 6) {
        NOX_WARN(LOG_MOD_MAIN,
                 "landlock: ABI v%d < 6 — abstract Unix soket kısıtlaması yok "
                 "(Linux 6.12+ gerekli)", abi);
    }

    /* Yerel uyumlu struct: upstream ilk üç __u64 alanı (handled_access_fs,
     * handled_access_net, scoped) ABI-stabil offset 0/8/16'dır. Eski
     * header'larda net/scoped alanı yoksa da runtime ABI'ye göre bit
     * gönderilebilir; kernel copy_struct_from_user, kendi struct'ını aşan
     * sıfır trailing byte'ları kabul eder. ABI < 4'te handled_net,
     * ABI < 6'da scoped sıfır kalır. */
    __u64 scoped = 0;
    if (abi >= 6)
        scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;

    /* handled/handled_net/scoped hex yalnız DEBUG'da loglanır; release'te
     * NOX_DEBUG derlenmeden çıkar (release log gürültüsü yok). */
    NOX_DEBUG(LOG_MOD_MAIN,
              "landlock: handled=0x%016llx handled_net=0x%016llx "
              "scoped=0x%016llx (abi=%d net_macros=%d tcp=%d udp=%d)",
              (unsigned long long)handled,
              (unsigned long long)handled_net,
              (unsigned long long)scoped,
              abi, net.macros_available ? 1 : 0, net.tcp ? 1 : 0,
              net.udp ? 1 : 0);

    struct nox_ll_ruleset_attr ruleset_attr = {
        .handled_access_fs = handled,
        .handled_access_net = handled_net,
        .scoped = scoped,
    };

    int ruleset_fd = sys_landlock_create_ruleset(&ruleset_attr,
                                                  sizeof(ruleset_attr), 0);
    if (ruleset_fd < 0) {
        int create_err = errno;
        if (landlock_syscall_status(ruleset_fd, create_err) ==
            NOX_LL_SYSCALL_UNSUPPORTED) {
            /* C-2 EK FIX: artık NOX_OK DEĞİL — sandbox kurulamadıysa
             * bunu çağırana "başarı" diye yalan söylemiyoruz. */
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: kernel'de devre dışı (lsm= boot parametresi?) "
                      "— dosya sistemi sandbox'ı KURULAMADI");
            return NOX_ERR_LANDLOCK_UNSUPPORTED;
        }
        NOX_ERROR(LOG_MOD_MAIN, "landlock: ruleset oluşturulamadı (%s)",
                  strerror(create_err));
        return NOX_ERR_CONFIG;
    }

    /* ── Downloads dizini kuralı — C-1 + C-2 BİRLEŞİK FIX ──
     *
     * "wanted" = uygulamanın downloads/ dizininde GERÇEKTEN ihtiyaç duyduğu
     * haklar, ABI farkı gözetmeden tam liste olarak yazılır.
     * Gerçek allowed_access, bunun `handled` ile kesişimidir.
     *
     * `wanted & handled` yalnızca allowed_access'in handled_access_fs'in
     * alt kümesi olmasını garanti eder; kernel'in EINVAL koşulunu kapatır.
     * Bu, istenen tüm hakların kısıtlandığı anlamına gelmez:
     *   - C-1: MAKE_REG wanted'ta → ABI uyumlu kernelde allowed'da da var →
     *          downloads'ta O_CREAT EACCES ile engellenmez.
     *   - C-2: TRUNCATE ABI<3'te handled'da yoktur. Bu durumda hak
     *          allowed'dan düşer, ama Landlock TRUNCATE'i o ABI'de zaten
     *          kısıtlayamaz. Yani "truncate güvenle reddediliyor" DEĞİL,
     *          "truncate hiç kısıtlanmıyor" demektir. Sandbox öncesi açılmış
     *          fd'ler de (F4) bu kapsamın dışındadır; Landlock açılış anında
     *          etiketlenmemiş fd'lere geriye dönük uygulanmaz.
     */
    __u64 wanted =
        LANDLOCK_ACCESS_FS_READ_FILE    |
        LANDLOCK_ACCESS_FS_WRITE_FILE   |
        LANDLOCK_ACCESS_FS_READ_DIR     |
        LANDLOCK_ACCESS_FS_REMOVE_FILE  |
        LANDLOCK_ACCESS_FS_MAKE_REG     |   /* C-1 FIX: yeni dosya oluşturmak için zorunlu */
        LANDLOCK_ACCESS_FS_TRUNCATE;
        /* MAKE_DIR / REFER bilerek eklenmedi — least-privilege:
         * downloads/ içinde alt dizin veya cross-dir rename kullanılmıyor */

    struct landlock_path_beneath_attr downloads_rule = {
        .allowed_access = nox_ll_compute_rule_rights(wanted, handled),
        .parent_fd = downloads_dir_fd,
    };

    int rc = sys_landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH,
                                    &downloads_rule, 0);
    if (rc < 0) {
        NOX_ERROR(LOG_MOD_MAIN, "landlock: downloads kuralı eklenemedi (%s)",
                  strerror(errno));
        close(ruleset_fd);
        return NOX_ERR_CONFIG;
    }

    /* ── config dizini için kural ekle — fd anchor, HOME parse yok (Q1 Şık A) ──
     * F3: yalnız okuma — REMOVE_FILE kaldırıldı. identity.key, salt ve
     * contacts.db (WAL/SHM dahil) config kökünden silinemez. Silme
     * ihtiyacı olan tek şey tor_data_<pid> içeriğidir; o ayrı kuralla
     * verilir. NOT: identity.key/salt event loop'ta RO okunabilir
     * (şeffaf, bilerek): dosyalar XSalsa20-Poly1305 şifreli, HS sonrası
     * RAM'de arena+mlock'ta, retry yok. */
    {
        struct landlock_path_beneath_attr config_rule = {
            .allowed_access =
                LANDLOCK_ACCESS_FS_READ_FILE |
                LANDLOCK_ACCESS_FS_READ_DIR,
            .parent_fd = config_dir_fd,
        };
        rc = sys_landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH,
                                  &config_rule, 0);
        if (rc < 0) {
            NOX_ERROR(LOG_MOD_MAIN, "landlock: config kuralı eklenemedi (%s)",
                      strerror(errno));
            close(ruleset_fd);
            return NOX_ERR_CONFIG;
        }
    }

    /* ── tor_data_<pid> için dar silme kuralı — F3 ──
     * Yalnız bu alt ağaçta dosya/dizin silme serbest:
     *   - torrc, listen.sock, Tor'un DataDirectory içeriği
     * READ_FILE/MAKE_* verilmez: uygulama burada yeni dosya üretmez
     * (torrc Landlock'tan önce yazıldı), yalnız temizler.
     * REMOVE_DIR bu dizinin ALTINDAKİ dizinler içindir; tor_data_dir'ın
     * kendisini silmek config kökünde REMOVE_DIR gerektirir ve bilerek
     * verilmez — boş dizin sonraki açılışta Landlock öncesi
     * cleanup_stale_tor_dirs ile temizlenir. */
    {
        __u64 td_wanted =
            LANDLOCK_ACCESS_FS_READ_DIR |
            LANDLOCK_ACCESS_FS_REMOVE_FILE |
            LANDLOCK_ACCESS_FS_REMOVE_DIR;
        struct landlock_path_beneath_attr tor_data_rule = {
            .allowed_access = nox_ll_compute_rule_rights(td_wanted, handled),
            .parent_fd = tor_data_fd,
        };
        rc = sys_landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH,
                                   &tor_data_rule, 0);
        if (rc < 0) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: tor_data kuralı eklenemedi (%s)",
                      strerror(errno));
            close(ruleset_fd);
            return NOX_ERR_CONFIG;
        }
    }

    /* ── socks.sock istisnası — yalnız ABI >= 9 ──
     * RESOLVE_UNIX handled edilince domain dışındaki tüm pathname Unix
     * soketlerine connect EACCES olur. Tor Landlock'tan önce spawn
     * edildiği için socks.sock domain dışındadır; yalnız o inode'a
     * dosya düzeyinde istisna tanınır. control.sock/listen.sock için
     * kural YOK — onlar kapalı kalmalı. */
    if (abi >= 9) {
        __u64 socks_allowed =
            nox_ll_compute_rule_rights(LANDLOCK_ACCESS_FS_RESOLVE_UNIX,
                                       handled);
        if (socks_allowed == 0) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: socks RESOLVE_UNIX maskesi boş — fail-closed");
            close(ruleset_fd);
            return NOX_ERR_CONFIG;
        }
        struct landlock_path_beneath_attr socks_rule = {
            .allowed_access = socks_allowed,
            .parent_fd = socks_fd,
        };
        rc = sys_landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH,
                                   &socks_rule, 0);
        if (rc < 0) {
            NOX_ERROR(LOG_MOD_MAIN,
                      "landlock: socks.sock RESOLVE_UNIX kuralı eklenemedi (%s)",
                      strerror(errno));
            close(ruleset_fd);
            return NOX_ERR_CONFIG;
        }
        NOX_INFO(LOG_MOD_MAIN,
                 "landlock: socks.sock RESOLVE_UNIX istisnası eklendi");
    } else {
        NOX_WARN(LOG_MOD_MAIN,
                 "landlock: ABI v%d < 9 — pathname Unix connect kısıtlanmıyor "
                 "(F1 açık)", abi);
    }

    /* ── no_new_privs ayarla ──
     * Landlock'un çalışması için gerekli. */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        NOX_ERROR(LOG_MOD_MAIN, "landlock: no_new_privs ayarlanamadı (%s)",
                  strerror(errno));
        close(ruleset_fd);
        return NOX_ERR_CONFIG;
    }

    /* ── Ruleset'i uygula ── */
    rc = sys_landlock_restrict_self(ruleset_fd, 0);
    if (rc < 0) {
        NOX_ERROR(LOG_MOD_MAIN, "landlock: restrict_self başarısız (%s)",
                  strerror(errno));
        close(ruleset_fd);
        return NOX_ERR_CONFIG;
    }

    s_landlock_active = true;

    close(ruleset_fd);

    /* Ağ kapsamı logu yalnız DEBUG'da; release'te sandbox aktif özeti kalır. */
    if (net.tcp && net.udp) {
        NOX_DEBUG(LOG_MOD_MAIN,
                  "landlock: ağ katmanı — TCP bind/connect reddedildi; "
                  "UDP bind/connect/send reddedildi (net-port kuralı yok)");
    } else if (net.tcp) {
        NOX_DEBUG(LOG_MOD_MAIN,
                  "landlock: ağ katmanı — TCP bind/connect reddedildi; "
                  "UDP kısıtsız (net-port kuralı yok)");
    } else if (net.udp) {
        NOX_DEBUG(LOG_MOD_MAIN,
                  "landlock: ağ katmanı — UDP bind/connect/send reddedildi; "
                  "TCP kısıtsız (net-port kuralı yok)");
    }

    NOX_INFO(LOG_MOD_MAIN,
             "landlock: sandbox aktif — downloads RW + config RO + "
             "tor_data silme, dışı yasak");
    return NOX_OK;
}

/* ================================================================
 * landlock_is_available
 *
 * Landlock ABI detectable mi? Kernel VERSION sorgusu abi>=1 ise true.
 * NOT: true "usable right now" demek değil — ruleset/add_rule/
 * no_new_privs/restrict_self sonrası hata çıkabilir. Gerçek aktiflik
 * için landlock_is_active() veya landlock_sandbox_init()==NOX_OK bak.
 * Returns: true/false
 * ================================================================ */

nox_hardbool_t landlock_is_available(void) {
    int abi = landlock_abi_version();
    return abi >= 1;
}

nox_hardbool_t landlock_is_active(void) {
    return s_landlock_active;
}

/* ================================================================
 * nox_ll_compute_rule_rights — C-1/C-2 için SAF maskeleme fonksiyonu
 *
 * Kernel syscall'ı içermez → herhangi bir CI runner'da test edilebilir
 * (tests/test_landlock_rights.c). Gerçek kernel gerekmez.
 *
 * Invariant: dönen değer her zaman @handled'ın alt kümesidir:
 *     (allowed | handled) == handled
 * Bu sayede kernel'in landlock_add_rule'da uyguladığı EINVAL
 * (allowed ⊄ handled) koşulu yapısal olarak asla oluşamaz.
 *
 * ÖNEMLİ: Bu fonksiyon yalnızca kural maskesini ABI'ye uyarlar.
 * @handled'da olmayan bir hak, Landlock tarafından kısıtlanamayan haktır;
 * maskeden düşmesi o hakkın güvenli biçimde reddedildiği anlamına GELMEZ.
 * Örn. ABI<3'te TRUNCATE handled'da yoktur → truncate hiç kısıtlanmaz.
 * ================================================================ */
__u64 nox_ll_compute_rule_rights(__u64 wanted, __u64 handled) {
    return wanted & handled;
}

#endif /* !NOX_NO_LANDLOCK */
