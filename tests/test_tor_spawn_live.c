/* SPDX-License-Identifier: GPL-3.0-or-later
 * test_tor_spawn_live.c — canlı Tor ile tor_spawn e2e testi.
 *
 * tor_spawn, wait_for_control_socket'un doğrulanmış probe bağlantısını
 * ikinci connect yapmadan doğrudan control kanalı olarak kullanır.
 * Bu test gerçek tor binary'si ile uçtan uca doğrular:
 *   tor_spawn -> tor_pid/ctrl_fd dolu -> fd üzerinde SO_PEERCRED re-verify
 *   -> tor_authenticate (devredilen probe fd üzerinden AUTHENTICATE).
 * Kapanışta Tor durdurulur, fd'ler kapatılır ve /proc/self/fd sayımı
 * başlangıçla aynı olmalıdır (sızıntı yok).
 *
 * tor binary yoksa SKIP (exit 0) — tests/test_tor_detach.sh ile aynı
 * sözleşme. make test kapsamında test wildcard'ıyla koşar.
 */
#define _GNU_SOURCE
#include "common.h"
#include "network.h"
#include "test_common.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Açık fd sayısı (/proc/self/fd) — sızıntı denetimi. Sayımın kendi
 * DIR fd'si iki ölçümde de aynı şekilde dahil olduğundan karşılaştırma
 * tutarlıdır. Hata → -1. */
static int count_open_fds(void) {
  DIR *d = opendir("/proc/self/fd");
  if (!d)
    return -1;
  int n = 0;
  struct dirent *e;
  while ((e = readdir(d)) != NULL) {
    if (e->d_name[0] == '.')
      continue;
    n++;
  }
  closedir(d);
  return n;
}

/* Tor child'ını durdur: SIGTERM, kısa bekleme, gerekirse SIGKILL. */
static void stop_tor(pid_t pid) {
  if (pid <= 0)
    return;
  kill(pid, SIGTERM);
  for (int i = 0; i < 50; i++) {
    int status;
    pid_t r = waitpid(pid, &status, WNOHANG);
    if (r == pid || (r < 0 && errno == ECHILD))
      return;
    struct timespec ts = {.tv_sec = 0, .tv_nsec = 100000000};
    nanosleep(&ts, NULL);
  }
  kill(pid, SIGKILL);
  (void)waitpid(pid, NULL, 0);
}

/* Dizin ağacını özyinelemeli sil (Tor data dizini keys/ vb. içerir). */
static int remove_tree(const char *path) {
  struct stat st;
  if (lstat(path, &st) != 0)
    return -1;
  if (!S_ISDIR(st.st_mode))
    return unlink(path);
  DIR *d = opendir(path);
  if (!d)
    return -1;
  int rc = 0;
  struct dirent *e;
  while ((e = readdir(d)) != NULL) {
    if (e->d_name[0] == '.')
      continue;
    char child[512];
    int n = snprintf(child, sizeof(child), "%s/%s", path, e->d_name);
    if (n < 0 || (size_t)n >= sizeof(child) || remove_tree(child) != 0)
      rc = -1;
  }
  closedir(d);
  if (rmdir(path) != 0)
    rc = -1;
  return rc;
}

static int test_tor_spawn_live_authenticate(void) {
  static struct app_state state;
  char dir[] = "/tmp/noxtor_spawn_live_XXXXXX";
  if (mkdtemp(dir) == NULL) {
    fprintf(stderr, "FAIL mkdtemp: %s\n", strerror(errno));
    return 1;
  }

  memset(&state, 0, sizeof(state));
  state.config_dir_fd = -1;
  state.tor_data_fd = -1;
  state.tor_ctrl_fd = -1;
  state.transport_type = TRANSPORT_DIRECT;
  if (snprintf(state.config_dir, sizeof(state.config_dir), "%s", dir) < 0) {
    fprintf(stderr, "FAIL config_dir snprintf\n");
    remove_tree(dir);
    return 1;
  }

  int fds_before = count_open_fds();
  int fails = 0;

  nox_err_t err = tor_spawn(&state);
  if (err != NOX_OK || state.tor_pid <= 0 || state.tor_ctrl_fd < 0) {
    fprintf(stderr, "FAIL tor_spawn err=%d tor_pid=%d ctrl_fd=%d\n",
            (int)err, (int)state.tor_pid, state.tor_ctrl_fd);
    fails = 1;
  } else {
    /* Devredilen probe fd hâlâ aynı doğrulanmış Tor sürecine bağlı mı? */
    if (tor_verify_peer(state.tor_ctrl_fd, state.tor_pid) != NOX_OK) {
      fprintf(stderr, "FAIL ctrl_fd üzerinde peer re-verify\n");
      fails = 1;
    }
    /* Asıl kanıt: probe bağlantısı AUTHENTICATE konuşabiliyor mu? */
    if (tor_authenticate(state.tor_ctrl_fd, state.tor_data_dir) != NOX_OK) {
      fprintf(stderr, "FAIL devredilen probe fd ile AUTHENTICATE\n");
      fails = 1;
    }
  }

  /* Temizlik her yolda: Tor'u durdur, fd'leri kapat, ağacı sil. */
  stop_tor(state.tor_pid);
  if (state.tor_ctrl_fd >= 0)
    close(state.tor_ctrl_fd);
  state.tor_ctrl_fd = -1;
  if (state.tor_data_fd >= 0)
    close(state.tor_data_fd);
  state.tor_data_fd = -1;

  int fds_after = count_open_fds();
  if (fds_before < 0 || fds_after != fds_before) {
    fprintf(stderr, "FAIL fd sızıntısı: %d -> %d\n", fds_before, fds_after);
    fails = 1;
  }
  if (remove_tree(dir) != 0)
    fprintf(stderr, "WARN geçici dizin tam silinemedi: %s\n", dir);

  return fails;
}

int main(void) {
  /* tor_spawn'ın exec yollarıyla aynı: /usr/bin/tor, /usr/local/bin/tor. */
  if (access("/usr/bin/tor", X_OK) != 0 &&
      access("/usr/local/bin/tor", X_OK) != 0) {
    printf("SKIP: tor binary bulunamadı (canlı tor_spawn testi atlandı)\n");
    return 0;
  }

  RUN_TEST(test_tor_spawn_live_authenticate);

  fprintf(stderr, "\n=== Sonuç: %d/%d test başarılı ===\n",
          tests_passed, tests_run);
  return tests_passed == tests_run ? 0 : 1;
}
