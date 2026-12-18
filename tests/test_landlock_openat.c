/* SPDX-License-Identifier: GPL-3.0-or-later
 * test_landlock_openat.c — landlock_open_unix_socket_at() sözleşme testleri.
 *
 * Doğrular:
 *   - Geçerli soket: O_PATH fd döner, S_ISSOCK.
 *   - dirfd < 0, boş/NULL ad, '/', "." ve ".." → EINVAL.
 *   - Normal dosya ve dizin → ENOTSOCK.
 *   - Son bileşen symlink → ENOTSOCK (O_PATH|O_NOFOLLOW symlink'in
 *     kendisini açar; fstat S_IFLNK görür).
 *   - Hardlink (st_nlink > 1) → EACCES.
 *   - Eksik ad → ENOENT.
 *
 * Kernel/Landlock gerektirmez; yalnız openat/fstat kullanılır.
 *
 * Compile:  (make test tarafından otomatik — TEST_SRCS wildcard)
 * Run:      ./tests/test_landlock_openat
 * ================================================================ */
#include "common.h"
#include "landlock_sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_passed = 0;
static int g_total = 0;

#define CHECK(cond, name) do {                                      \
    g_total++;                                                      \
    if (cond) {                                                     \
        g_passed++;                                                 \
        printf("  [%2d] %-58s OK\n", g_total, name);                \
    } else {                                                        \
        printf("  [%2d] %-58s FAIL\n", g_total, name);              \
    }                                                               \
} while (0)

#define CHECK_ERR(call, expected, name) do {                        \
    errno = 0;                                                      \
    int rc_ = (call);                                               \
    int err_ = errno;                                               \
    g_total++;                                                      \
    if (rc_ < 0 && err_ == (expected)) {                            \
        g_passed++;                                                 \
        printf("  [%2d] %-58s OK\n", g_total, name);                \
    } else {                                                        \
        printf("  [%2d] %-58s FAIL (rc=%d errno=%d, beklenen %d)\n",\
               g_total, name, rc_, err_, (expected));               \
    }                                                               \
} while (0)

static int make_listener(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;

    size_t len = strlen(path);
    if (len >= sizeof(addr.sun_path)) {
        close(fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(addr.sun_path, path, len + 1);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

int main(void) {
    printf("=== landlock_open_unix_socket_at() sözleşme testi ===\n");

    char tmpl[] = "/tmp/noxtor-openat-XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) {
        printf("  [FAIL] mkdtemp: %s\n", strerror(errno));
        return 1;
    }

    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        printf("  [FAIL] dizin açılamadı: %s\n", strerror(errno));
        rmdir(dir);
        return 1;
    }

    char socks_path[128];
    char hard_path[128];
    int n1 = snprintf(socks_path, sizeof(socks_path), "%s/socks.sock", dir);
    int n2 = snprintf(hard_path, sizeof(hard_path), "%s/hardbase.sock", dir);
    if (n1 <= 0 || (size_t)n1 >= sizeof(socks_path) ||
        n2 <= 0 || (size_t)n2 >= sizeof(hard_path)) {
        printf("  [FAIL] test yolu çok uzun\n");
        close(dirfd);
        rmdir(dir);
        return 1;
    }

    int socks_listener = make_listener(socks_path);
    int hard_listener = make_listener(hard_path);
    int regfd = openat(dirfd, "notasock",
                       O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (socks_listener < 0 || hard_listener < 0 || regfd < 0 ||
        mkdirat(dirfd, "subdir", 0700) != 0 ||
        symlinkat("socks.sock", dirfd, "link.sock") != 0) {
        printf("  [FAIL] fixture oluşturulamadı: %s\n", strerror(errno));
        if (socks_listener >= 0) close(socks_listener);
        if (hard_listener >= 0) close(hard_listener);
        if (regfd >= 0) close(regfd);
        close(dirfd);
        rmdir(dir);
        return 1;
    }
    close(regfd);

    /* ── Başarı yolu ── */
    errno = 0;
    int fd = landlock_open_unix_socket_at(dirfd, "socks.sock");
    CHECK(fd >= 0, "geçerli soket: fd döner");
    if (fd >= 0) {
        struct stat st;
        CHECK(fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode),
              "geçerli soket: dönen fd S_ISSOCK");
        int fl = fcntl(fd, F_GETFL);
        CHECK(fl >= 0 && (fl & O_PATH) == O_PATH,
              "geçerli soket: dönen fd O_PATH");
        close(fd);
    }

    /* ── Ad doğrulaması ── */
    CHECK_ERR(landlock_open_unix_socket_at(-1, "socks.sock"),
              EINVAL, "dirfd < 0 → EINVAL");
    CHECK_ERR(landlock_open_unix_socket_at(dirfd, NULL),
              EINVAL, "name NULL → EINVAL");
    CHECK_ERR(landlock_open_unix_socket_at(dirfd, ""),
              EINVAL, "name boş → EINVAL");
    CHECK_ERR(landlock_open_unix_socket_at(dirfd, "sub/socks.sock"),
              EINVAL, "name '/' içerir → EINVAL");
    CHECK_ERR(landlock_open_unix_socket_at(dirfd, "."),
              EINVAL, "name '.' → EINVAL");
    CHECK_ERR(landlock_open_unix_socket_at(dirfd, ".."),
              EINVAL, "name '..' → EINVAL");

    /* ── Tür ve yol hataları ── */
    CHECK_ERR(landlock_open_unix_socket_at(dirfd, "notasock"),
              ENOTSOCK, "normal dosya → ENOTSOCK");
    CHECK_ERR(landlock_open_unix_socket_at(dirfd, "subdir"),
              ENOTSOCK, "dizin → ENOTSOCK");
    /* O_PATH|O_NOFOLLOW symlink'in kendisini açar (ELOOP vermez);
     * fstat S_IFLNK görüp ENOTSOCK ile reddeder. */
    CHECK_ERR(landlock_open_unix_socket_at(dirfd, "link.sock"),
              ENOTSOCK, "symlink → ENOTSOCK (S_IFLNK reddi)");
    CHECK_ERR(landlock_open_unix_socket_at(dirfd, "missing.sock"),
              ENOENT, "eksik ad → ENOENT");

    /* ── Hardlink reddi ── */
    if (linkat(dirfd, "hardbase.sock", dirfd, "hard.sock", 0) == 0) {
        CHECK_ERR(landlock_open_unix_socket_at(dirfd, "hard.sock"),
                  EACCES, "hardlink (nlink=2) → EACCES");
    } else {
        printf("  [SKIP] hardlink desteklenmiyor (errno=%d %s)\n",
               errno, strerror(errno));
    }

    /* ── Temizlik ── */
    close(socks_listener);
    close(hard_listener);
    (void)unlinkat(dirfd, "hard.sock", 0);
    (void)unlinkat(dirfd, "hardbase.sock", 0);
    (void)unlinkat(dirfd, "link.sock", 0);
    (void)unlinkat(dirfd, "socks.sock", 0);
    (void)unlinkat(dirfd, "notasock", 0);
    (void)unlinkat(dirfd, "subdir", AT_REMOVEDIR);
    close(dirfd);
    (void)rmdir(dir);

    printf("\nSonuç: %d/%d\n", g_passed, g_total);
    return g_passed == g_total ? 0 : 1;
}
