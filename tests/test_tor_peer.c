/* SPDX-License-Identifier: GPL-3.0-or-later
 * test_tor_peer.c — tor_verify_peer (SO_PEERCRED) + wait_for_control_socket.
 * Doğru child pid kabul; yanlış pid/geçersiz fd/socket olmayan fd ret.
 * wait_for_control_socket: başarılı fd devri, mismatch/timeout/ölü-tor
 * yollarında *fd_out=-1 ve fd sızıntısı yok (tor_spawn artık probe
 * fd'sini doğrudan kullanır, ikinci connect yok).
 */
#define _GNU_SOURCE
#include "common.h"
#include "network.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* Dinleyici child: path'i bind+listen eder, hazır olunca ready_fd'e 1 byte
 * yazar, done_r'den 1 byte gelene kadar yaşar. Hata → _exit(1). */
static pid_t spawn_listener(const char *path, int ready_fd, int done_r) {
  pid_t child = fork();
  if (child < 0)
    return -1;
  if (child == 0) {
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    size_t len = strlen(path);
    if (s < 0 || len >= sizeof(a.sun_path))
      _exit(1);
    memcpy(a.sun_path, path, len + 1);
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        listen(s, 4) != 0)
      _exit(1);
    char c = 'R';
    if (write(ready_fd, &c, 1) != 1)
      _exit(1);
    char d;
    (void)read(done_r, &d, 1); /* parent bitene kadar yaşa */
    _exit(0);
  }
  return child;
}

/* path'e bağlan; hata → -1 */
static int connect_unix(const char *path) {
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -1;
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  size_t len = strlen(path);
  if (len >= sizeof(a.sun_path)) {
    close(fd);
    return -1;
  }
  memcpy(a.sun_path, path, len + 1);
  if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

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

/* Canlı bekçi child: waitpid liveness kontrolleri için tor_pid taklidi. */
static pid_t spawn_sleeper(void) {
  pid_t child = fork();
  if (child == 0) {
    for (;;)
      pause();
  }
  return child;
}

int main(void) {
  printf("=== tor_verify_peer (SO_PEERCRED) testi — bulgu 2.1 ===\n");
  printf("Gerçek AF_UNIX dinleyici child ile peer kimlik doğrulaması\n\n");

  char dir[] = "/tmp/noxtor_peer_XXXXXX";
  if (mkdtemp(dir) == NULL) {
    printf("[FAIL] mkdtemp: %s\n", strerror(errno));
    return 1;
  }
  char sock_path[sizeof(dir) + 16];
  snprintf(sock_path, sizeof(sock_path), "%s/control.sock", dir);

  int ready_pipe[2];
  int done_pipe[2];
  if (pipe(ready_pipe) != 0 || pipe(done_pipe) != 0) {
    printf("[FAIL] pipe: %s\n", strerror(errno));
    rmdir(dir);
    return 1;
  }

  pid_t listener = spawn_listener(sock_path, ready_pipe[1], done_pipe[0]);
  close(ready_pipe[1]);
  close(done_pipe[0]);
  if (listener < 0) {
    printf("[FAIL] fork\n");
    rmdir(dir);
    return 1;
  }

  char r = 0;
  if (read(ready_pipe[0], &r, 1) != 1) {
    printf("[FAIL] dinleyici soketi bind edemedi\n");
    kill(listener, SIGKILL);
    waitpid(listener, NULL, 0);
    rmdir(dir);
    return 1;
  }

  int passed = 0;
  int total = 0;
  int cfd = connect_unix(sock_path);

  if (cfd >= 0) {
    /* 1) Gerçek dinleyici kabul edilir */
    total++;
    if (tor_verify_peer(cfd, listener) == NOX_OK) {
      printf("[OK] gerçek dinleyici doğrulandı (PID=%d)\n", (int)listener);
      passed++;
    } else {
      printf("[FAIL] gerçek dinleyici reddedildi!\n");
    }

    /* 2) Sahte soket taklidi: peer pid'i beklenenle uyuşmuyor */
    total++;
    nox_err_t peer_err = tor_verify_peer(cfd, getpid());
    if (peer_err == NOX_ERR_PEER) {
      printf("[OK] yanlış PID reddedildi (beklenen=%d, gerçek peer=%d)\n",
             (int)getpid(), (int)listener);
      passed++;
    } else {
      printf("[FAIL] yanlış PID reddedilmedi (err=%d, beklenen %d) — "
             "impersonation açık!\n",
             (int)peer_err, (int)NOX_ERR_PEER);
    }
    close(cfd);
  } else {
    total++;
    printf("[FAIL] test soketine connect edilemedi\n");
  }

  /* 3) Geçersiz fd — getsockopt hatası NOX_ERR_NET olmalı */
  total++;
  nox_err_t badfd_err = tor_verify_peer(-1, listener);
  if (badfd_err == NOX_ERR_NET) {
    printf("[OK] geçersiz fd reddedildi (NOX_ERR_NET)\n");
    passed++;
  } else {
    printf("[FAIL] geçersiz fd yanlış kodla döndü (err=%d, beklenen %d)\n",
           (int)badfd_err, (int)NOX_ERR_NET);
  }

  /* 4) Socket olmayan fd (getsockopt ENOTSOCK) — NOX_ERR_NET */
  total++;
  int nfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
  if (nfd >= 0) {
    nox_err_t notsock_err = tor_verify_peer(nfd, listener);
    if (notsock_err == NOX_ERR_NET) {
      printf("[OK] socket olmayan fd reddedildi (NOX_ERR_NET)\n");
      passed++;
    } else {
      printf("[FAIL] socket olmayan fd yanlış kodla döndü "
             "(err=%d, beklenen %d)\n",
             (int)notsock_err, (int)NOX_ERR_NET);
    }
    close(nfd);
  } else {
    printf("[FAIL] /dev/null açılamadı: %s\n", strerror(errno));
  }

  /* 5) wait_for_control_socket başarısı: doğrulanmış fd çağırana devredilir
   * (tor_spawn bunu asıl control kanalı yapar); kapatınca sızıntı yok. */
  total++;
  {
    int before = count_open_fds();
    int wfd = -1;
    nox_err_t werr = wait_for_control_socket(listener, sock_path, 5, &wfd);
    int during = count_open_fds();
    int reverified = (wfd >= 0) ? (tor_verify_peer(wfd, listener) == NOX_OK) : 0;
    if (wfd >= 0)
      close(wfd);
    int after = count_open_fds();
    if (werr == NOX_OK && wfd >= 0 && reverified && during == before + 1 &&
        after == before) {
      printf("[OK] wait başarılı, fd devri+yeniden doğrulama OK, sızıntı yok\n");
      passed++;
    } else {
      printf("[FAIL] wait devri hatalı (err=%d fd=%d reverify=%d fd %d/%d/%d)\n",
             (int)werr, wfd, reverified, before, during, after);
    }
  }

  /* 6) Mismatch: NOX_ERR_PEER, *fd_out=-1, probe fd kapatılır (sızıntı yok).
   * Beklenen pid canlı bir child olmalı (sleeper); yoksa waitpid ECHILD
   * ile connect'e varmadan döner. Dinleyici peer'ı sleeper değildir. */
  total++;
  {
    pid_t sleeper = spawn_sleeper();
    int before = count_open_fds();
    int wfd = 12345;
    nox_err_t werr = (sleeper > 0)
        ? wait_for_control_socket(sleeper, sock_path, 5, &wfd)
        : NOX_ERR_TOR;
    int after = count_open_fds();
    if (sleeper > 0) {
      kill(sleeper, SIGKILL);
      waitpid(sleeper, NULL, 0);
    }
    if (sleeper > 0 && werr == NOX_ERR_PEER && wfd == -1 && after == before) {
      printf("[OK] mismatch NOX_ERR_PEER, fd devri yok, sızıntı yok\n");
      passed++;
    } else {
      printf("[FAIL] mismatch hatalı (err=%d fd=%d fd %d->%d)\n",
             (int)werr, wfd, before, after);
    }
  }

  /* 7) Timeout: dinleyicisiz path (canlı listener pid'i liveness için),
   * NOX_ERR_TIMEOUT, *fd_out=-1, sızıntı yok (~1 sn sürer) */
  total++;
  {
    char nope[sizeof(dir) + 16];
    snprintf(nope, sizeof(nope), "%s/nope.sock", dir);
    int before = count_open_fds();
    int wfd = 12345;
    nox_err_t werr = wait_for_control_socket(listener, nope, 1, &wfd);
    int after = count_open_fds();
    if (werr == NOX_ERR_TIMEOUT && wfd == -1 && after == before) {
      printf("[OK] timeout NOX_ERR_TIMEOUT, fd devri yok, sızıntı yok\n");
      passed++;
    } else {
      printf("[FAIL] timeout hatalı (err=%d fd=%d fd %d->%d)\n",
             (int)werr, wfd, before, after);
    }
  }

  /* 8) Aşırı uzun path: NOX_ERR_CONFIG, *fd_out=-1, sızıntı yok */
  total++;
  {
    char longpath[256];
    memset(longpath, 'a', sizeof(longpath) - 1);
    longpath[sizeof(longpath) - 1] = '\0';
    int before = count_open_fds();
    int wfd = 12345;
    nox_err_t werr = wait_for_control_socket(listener, longpath, 5, &wfd);
    int after = count_open_fds();
    if (werr == NOX_ERR_CONFIG && wfd == -1 && after == before) {
      printf("[OK] uzun path NOX_ERR_CONFIG, fd devri yok, sızıntı yok\n");
      passed++;
    } else {
      printf("[FAIL] uzun path hatalı (err=%d fd=%d fd %d->%d)\n",
             (int)werr, wfd, before, after);
    }
  }

  /* Temizlik: dinleyiciyi serbest bırak + dizini kaldır */
  char d = 'D';
  (void)write(done_pipe[1], &d, 1);
  close(done_pipe[1]);
  close(ready_pipe[0]);
  waitpid(listener, NULL, 0);
  unlink(sock_path);

  /* 9) Ölü/reap edilmiş Tor pid: NOX_ERR_TOR, *fd_out=-1, sızıntı yok */
  total++;
  {
    pid_t dead = spawn_sleeper();
    if (dead > 0) {
      kill(dead, SIGKILL);
      waitpid(dead, NULL, 0);
      int before = count_open_fds();
      int wfd = 12345;
      nox_err_t werr = wait_for_control_socket(dead, sock_path, 5, &wfd);
      int after = count_open_fds();
      if (werr == NOX_ERR_TOR && wfd == -1 && after == before) {
        printf("[OK] ölü Tor pid NOX_ERR_TOR, fd devri yok, sızıntı yok\n");
        passed++;
      } else {
        printf("[FAIL] ölü pid hatalı (err=%d fd=%d fd %d->%d)\n",
               (int)werr, wfd, before, after);
      }
    } else {
      printf("[FAIL] sleeper child fork edilemedi\n");
    }
  }

  rmdir(dir);

  printf("\nSonuç: %d/%d test başarılı\n", passed, total);
  return (passed == total) ? 0 : 1;
}
