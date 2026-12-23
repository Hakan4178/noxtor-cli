/* SPDX-License-Identifier: GPL-3.0-or-later
 * landlock_sandbox.h — Landlock LSM dosya erişim kısıtlaması
 *
 * open/openat/creat'i sadece downloads dizinine kısıtlar; ABI >= 4'te
 * TCP bind/connect'i, ABI >= 10'da UDP bind/connect/send'i tümüyle
 * reddeder; ABI >= 6'da domain dışı abstract Unix soketlere connect'i
 * kapatır (scope); ABI >= 9'da pathname Unix soketlerine connect'i de
 * kısıtlar ve yalnız Tor'un socks.sock inode'una dosya düzeyinde istisna
 * tanır. Config kökü salt-okunur; silme hakkı yalnız tor_data_<pid>
 * dizinine verilir (F3) — identity.key/salt/contacts.db config kökünden
 * silinemez. Eski linux/landlock.h UAPI bit fallback'leri runtime ABI
 * kapılarıyla korunur. Kernel 5.13+ gerektirir. Desteklemiyorsa
 * fail-closed (landlock_sandbox_init NOX_ERR_* döner, sessiz devam yok).
 */

#ifndef PARANOID_LANDLOCK_SANDBOX_H
#define PARANOID_LANDLOCK_SANDBOX_H

#include "common.h"

/* Android/arm64 build'inde (NOX_PLATFORM_ANDROID) Landlock yoktur:
 * Linux UAPI tipleri ve hak maskeleri derlenmez. Normal Linux/x86
 * build'inde bu blok aynen korunur. */
#ifndef NOX_NO_LANDLOCK

#include <linux/landlock.h>

/* Eski kernel header'larıyla derlenen binary yeni kernelde sessizce
 * korumasız kalmasın: UAPI bit değerleri sabittir; makro yoksa fallback
 * tanımla. Runtime'da yalnız ilgili ABI'ya ulaşılınca handled'a eklenir
 * (ABI 2 REFER, 3 TRUNCATE, 5 IOCTL_DEV, 6 abstract Unix scope,
 * 9 RESOLVE_UNIX). */
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#endif
#ifndef LANDLOCK_ACCESS_FS_RESOLVE_UNIX
#define LANDLOCK_ACCESS_FS_RESOLVE_UNIX (1ULL << 16)
#endif
#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#endif

/* `struct landlock_ruleset_attr` upstream'de genişleyen ilk üç alanı ABI
 * sabitidir (offset 0/8/16): handled_access_fs, handled_access_net,
 * scoped. Eski header'larda net/scoped alanları (veya net alanı) yoktur;
 * kernel `copy_struct_from_user` kendi struct'ını aşan sıfır trailing
 * byte'ları kabul eder, eksik alanları sıfırlar. Bu yüzden sabit üç
 * alanlı yerel struct kullanılır: eski header'la derlenen binary de
 * runtime ABI >= 6 olduğunda abstract Unix scope bitini gönderebilir.
 * Statik assert'ler (aşağıda) alan offset'lerini ABI'ye sabitler. */
struct nox_ll_ruleset_attr {
    __u64 handled_access_fs;
    __u64 handled_access_net;
    __u64 scoped;
};

NOX_STATIC_ASSERT(sizeof(struct nox_ll_ruleset_attr) == 24,
                  "landlock_ruleset_attr ilk 3 alan 24 byte");
NOX_STATIC_ASSERT(offsetof(struct nox_ll_ruleset_attr, handled_access_fs) == 0,
                  "handled_access_fs offset 0");
NOX_STATIC_ASSERT(offsetof(struct nox_ll_ruleset_attr, handled_access_net) == 8,
                  "handled_access_net offset 8");
NOX_STATIC_ASSERT(offsetof(struct nox_ll_ruleset_attr, scoped) == 16,
                  "scoped offset 16");

/* UDP ağ hakları ABI 10 (Linux 7.2). `handled_access_net` alanı 6.7'de
 * geldiği için bu sabitleri yalnız alanın var olduğu header'larda
 * tanımla; pre-6.7 header'da ne alan ne de bu bitler kullanılır. Bit
 * değerleri upstream UAPI'de sabittir (BIND=1<<2, CONNECT_SEND=1<<3);
 * runtime'da yalnız abi >= 10 ise handled'a eklenir. */
#ifdef LANDLOCK_ACCESS_NET_BIND_TCP
#ifndef LANDLOCK_ACCESS_NET_BIND_UDP
#define LANDLOCK_ACCESS_NET_BIND_UDP (1ULL << 2)
#endif
#ifndef LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP
#define LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP (1ULL << 3)
#endif
#endif

/* Ağ hakları makro seti derleme zamanında eksiksiz mi? Fallback'ler
 * yukarıda TCP header'ı varsa UDP'yi tamamlar; pre-6.7 header'da hiçbir
 * LANDLOCK_ACCESS_NET_* makrosu yoktur. Release build bu durumda
 * sessizce ağ kısıtı olmadan derlenmemeli (#error); debug build devam
 * eder, landlock_sandbox_init() runtime'da "ağ kısıtı yok" uyarısı basar. */
#if defined(LANDLOCK_ACCESS_NET_BIND_TCP) && \
    defined(LANDLOCK_ACCESS_NET_CONNECT_TCP) && \
    defined(LANDLOCK_ACCESS_NET_BIND_UDP) && \
    defined(LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP)
#define NOX_LL_NET_RIGHTS_AVAILABLE 1
#else
#define NOX_LL_NET_RIGHTS_AVAILABLE 0
#endif

#if !NOX_LL_NET_RIGHTS_AVAILABLE
#  ifdef NDEBUG
#    error "Release build requires Landlock network rights (LANDLOCK_ACCESS_NET_*; Linux 6.7+ / ABI 4+)"
#  else
#    warning "linux/landlock.h lacks Landlock network rights (LANDLOCK_ACCESS_NET_*); runtime network confinement disabled (release build fails at compile time)"
#  endif
#endif

/* ABI 1 temel haklar — REFER/TRUNCATE/IOCTL_DEV/RESOLVE_UNIX hariç
 * (ABI'ye göre koşullu eklenir). Tek kaynak: landlock_sandbox.c hem
 * handled hem testler buradan türetir. */
#define NOX_LL_BASE_RIGHTS \
    (LANDLOCK_ACCESS_FS_EXECUTE      | \
     LANDLOCK_ACCESS_FS_WRITE_FILE   | \
     LANDLOCK_ACCESS_FS_READ_FILE    | \
     LANDLOCK_ACCESS_FS_READ_DIR     | \
     LANDLOCK_ACCESS_FS_REMOVE_DIR   | \
     LANDLOCK_ACCESS_FS_REMOVE_FILE  | \
     LANDLOCK_ACCESS_FS_MAKE_CHAR    | \
     LANDLOCK_ACCESS_FS_MAKE_DIR     | \
     LANDLOCK_ACCESS_FS_MAKE_REG     | \
     LANDLOCK_ACCESS_FS_MAKE_SOCK    | \
     LANDLOCK_ACCESS_FS_MAKE_FIFO    | \
     LANDLOCK_ACCESS_FS_MAKE_BLOCK   | \
     LANDLOCK_ACCESS_FS_MAKE_SYM)

/**
 * nox_ll_compute_rule_rights — C-1/C-2 test edilebilirliği için saf fonksiyon.
 *
 * Path-beneath kuralının allowed_access'ı, wanted hakların handled setiyle
 * kesişimidir. Kernel, allowed_access'ın handled_access_fs'in alt kümesi
 * olmasını zorunlu tutar (ihlalde EINVAL — eski C-2 bug'ı).
 *
 * - C-1: MAKE_REG wanted'ta olmalı (yoksa downloads'da O_CREAT → EACCES)
 * - C-2: wanted'taki ABI üstü haklar (TRUNCATE vb.) allowed'dan elenir;
 *   ancak bu, o hakkın kısıtlandığı anlamına gelmez. handled'da olmayan
 *   hak Landlock tarafından hiç kısıtlanmaz (ABI<3'te truncate gibi).
 *
 * @wanted:  uygulamanın ihtiyaç duyduğu haklar (ABI farkı gözetmeksizin)
 * @handled: ruleset'in handled_access_fs'i (ABI'ye göre hazırlanmış)
 * Return:   allowed_access — her zaman handled'ın alt kümesi
 */
__u64 nox_ll_compute_rule_rights(__u64 wanted, __u64 handled);

/**
 * nox_ll_net_rights_t — ABI'ye göre ağ katmanı kapsamı (saf, test edilebilir).
 *
 * handled_net: ruleset'e yazılacak handled_access_net bit maskesi.
 * tcp / udp:   ilgili katmanın gerçekten handled olup olmadığı; NOX_DEBUG
 *              ağ kapsamı logu ve uyarılar bu bayraklara göre seçilir
 *              (ABI 4-9'da UDP yok; kapsam logu release'te basılmaz).
 * macros_available: LANDLOCK_ACCESS_NET_* makro seti bu derlemede mevcut mu?
 */
typedef struct {
    __u64 handled_net;
    bool tcp;
    bool udp;
    bool macros_available;
} nox_ll_net_rights_t;

nox_ll_net_rights_t nox_ll_net_rights_for_abi(int abi);

#endif /* !NOX_NO_LANDLOCK */

/* F5: Landlock dosya sistemi politikası — saf karar yardımcısı.
 * event_loop yalnız bu kararı mesaj/çıkışa çevirir; test matrisi
 * kernel gerektirmez. */
typedef enum {
    NOX_LL_FS_RUN = 0,          /* sandbox aktif, devam */
    NOX_LL_FS_RUN_UNSANDBOXED,  /* yalnız unsupported + açık onay */
    NOX_LL_FS_ABORT             /* fail-closed */
} nox_ll_fs_policy_t;

nox_ll_fs_policy_t landlock_fs_policy_decide(bool fds_ok,
                                             nox_err_t init_rc,
                                             bool active,
                                             bool allow_unsandboxed);

/* F5/ABI probe: syscall sonucu + errno sınıflandırması — saf,
 * kernel gerektirmez. ret >= 0 → OK; ret < 0 + ENOSYS/EOPNOTSUPP →
 * UNSUPPORTED; ret < 0 + diğer → CONFIG_ERROR. ABI == 0 kontrolü
 * çağırana aittir (landlock_sandbox_init bunu UNSUPPORTED sayar). */
typedef enum {
    NOX_LL_SYSCALL_OK = 0,
    NOX_LL_SYSCALL_UNSUPPORTED,
    NOX_LL_SYSCALL_CONFIG_ERROR
} nox_ll_syscall_status_t;

nox_ll_syscall_status_t landlock_syscall_status(int ret, int err);

/**
 * landlock_abi_version — Kernel Landlock ABI sürümü.
 *
 * Return: ABI (>=1) veya hata durumunda -1 (errno set).
 */
int landlock_abi_version(void);

/**
 * landlock_open_unix_socket_at — Bir pathname Unix soketini dirfd'e göre
 * O_PATH ile aç ve kimliğini doğrula.
 *
 * @dirfd: Doğrulanmış dizin fd'si (üretimde tor_data_fd).
 * @name:  Tek path bileşeni (ör. "socks.sock"); boş ad, '/', "." ve ".."
 *         EINVAL ile reddedilir.
 *
 * openat(dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC) kullanır; fstat ile
 * S_ISSOCK, st_uid == geteuid() ve st_nlink == 1 doğrular. Başarıda fd,
 * hatada -1 (errno set). Dönen fd yalnız Landlock kuralı için kullanılmalı,
 * okuma/yazma/connect için değil.
 */
int landlock_open_unix_socket_at(int dirfd, const char *name);

/**
 * landlock_sandbox_init — Landlock sandbox'ı başlat.
 *
 * @config_dir_fd:    config dizinin fd'si (O_DIRECTORY|O_NOFOLLOW, main:ensure_config_dir)
 *                    — salt-okunur (READ_FILE|READ_DIR). <0, dizin değil
 *                    veya st_uid != geteuid() ise fail-closed.
 * @downloads_dir_fd: downloads dizinin fd'si (O_DIRECTORY|O_NOFOLLOW); <0,
 *                    dizin değil veya st_uid != geteuid() ise fail-closed.
 * @tor_data_fd:      tor_data_<pid> dizinin fd'si (O_DIRECTORY|O_NOFOLLOW,
 *                    generate_torrc). Silme kuralının tek anchor'ı:
 *                    READ_DIR|REMOVE_FILE|REMOVE_DIR. <0, dizin değil veya
 *                    st_uid != geteuid() ise fail-closed.
 * @socks_fd:         Tor socks.sock için O_PATH fd'si
 *                    (landlock_open_unix_socket_at). ABI >= 9'da zorunlu;
 *                    ABI < 9'da yok sayılır (-1 geçilebilir).
 *
 * fd = anchor, path'e asla geri dönülmez (TOCTOU kapalı).
 * Sadece downloads (RW) + config (RO) + tor_data (silme) altında erişim
 * verilir; ABI >= 4'te TCP bind/connect, ABI >= 10'da UDP
 * bind/connect/send default-deny'dir (net-port kuralı yok); ABI >= 6'da
 * domain dışı abstract Unix soketlere connect EPERM'dir; ABI >= 9'da
 * ayrıca yalnız socks_fd inode'una RESOLVE_UNIX istisnası tanınır.
 * Ağ kapsamı eksikse (ABI < 4 TCP, ABI 4-9 UDP veya eski header) sessiz
 * düşülmez: NOX_WARN("ağ kısıtı yok…") basılır; NOX_DEBUG ağ kapsamı logu
 * (release'te derlenmez) yalnız gerçekten handled olan TCP/UDP kapsamını
 * söyler. Eski header'da FS/scope bitleri fallback + runtime ABI kapısıyla
 * yine uygulanır. Başarısız her çağrı `landlock_is_active()` false bırakır.
 *
 * Return: NOX_OK veya NOX_ERR_CONFIG / NOX_ERR_LANDLOCK_UNSUPPORTED
 */
nox_err_t landlock_sandbox_init(int config_dir_fd, int downloads_dir_fd,
                                int tor_data_fd, int socks_fd);

/**
 * landlock_is_available — Landlock ABI detectable mi? (hardened)
 *
 * Kernel Landlock `LANDLOCK_CREATE_RULESET_VERSION` sorgusuna
 * `abi>=1` ile cevap veriyorsa true döner.
 *
 * NOT: true olması "usable right now" demek değildir.
 * `landlock_sandbox_init()` sonrası `ruleset creation`, `add_rule`,
 * `no_new_privs`, `restrict_self` adımlarında hata çıkabilir.
 * Gerçek aktiflik için `landlock_is_active()` veya
 * `landlock_sandbox_init()` dönüşü (`NOX_OK`) kontrol edilmeli.
 *
 * Return: hardened true (ABI detectable) veya false
 */
nox_hardbool_t landlock_is_available(void);

/**
 * landlock_is_active — Landlock gerçekten uygulandı mı? (hardened)
 *
 * landlock_sandbox_init() başarılı olduysa true döner; her init çağrısı
 * başlangıçta bayrağı false yapar, başarısız çağrı sonrası false kalır.
 *
 * Return: hardened true/false
 */
nox_hardbool_t landlock_is_active(void);

#endif /* PARANOID_LANDLOCK_SANDBOX_H */
