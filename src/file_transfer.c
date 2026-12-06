/* SPDX-License-Identifier: GPL-3.0-or-later
 * file_transfer.c — Dosya transfer yönetimi implementasyonu
 */

#include "file_transfer.h"
#include "common.h"
#include "frame_queue.h"
#include "network.h"
#include "noise.h"
#include "state_machine.h"
#include "frontend.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <libgen.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/statvfs.h>

/* ================================================================
 * YARDIMCI METOTLAR
 * ================================================================ */

/* K-26: tek dosya boyutu kotası. Toplam kota/onay ayrı iştir; bu
 * helper 100 GiB tavanını tek bir nox_err_t değerine bağlar. */
nox_err_t file_transfer_check_quota(uint64_t size) {
  return (size > NOX_MAX_FILE_SIZE) ? NOX_ERR_QUOTA : NOX_OK;
}

/* H3: RX plaintext tamponunu sıfırla. Dispatch sonrası ham `pt` işaretçisi
 * kullanılamaz — cleanup rx_pt_buf'u serbest bırakıp NULL'lamış olabilir;
 * bu yüzden sahip alan guard'la okunur (plan §2.4). */
static void rx_pt_zero(struct peer_session *ps) {
  if (ps->rx_pt_buf)
    sodium_memzero(ps->rx_pt_buf, NOX_MAX_MSG_LEN + 1);
}

/* PATCH: HIGH‑2 — max_len sınırı ve null garantisi eklenmiş sanitize */
// Real attack surface in practice: untrusted filename (path traversal)
void sanitize_filename(char *name, size_t max_len) {
  if (!name || max_len == 0)
    return;

  /* 1. Yol ayırıcılarını kes — sadece basename'i al */
  char *slash = strrchr(name, '/');
  if (slash) {
    size_t remain = strlen(slash + 1) + 1;
    if (remain > max_len)        /* PATCH: taşma koruması */
      remain = max_len;
    memmove(name, slash + 1, remain);
    name[max_len - 1] = '\0';    /* PATCH: null sonlandırmayı garanti et */
  }

  /* Uzunluğu max_len ile sınırla */
  size_t len = strlen(name);
  if (len >= max_len) {
    len = max_len - 1;
    name[len] = '\0';
  }

  /* 2. Whitelist filtresi — izin verilmeyen her karakter '_' olur */
  for (size_t i = 0; i < len; i++) {
    char c = name[i];
    bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    if (!allowed) {
      name[i] = '_';
    }
  }

  /* 3. Ardışık nokta ("..") engelle — her ".." → "__" */
  for (size_t i = 0; i + 1 < len; i++) {
    if (name[i] == '.' && name[i + 1] == '.') {
      name[i] = '_';
      name[i + 1] = '_';
    }
  }

  /* 4. Baştaki nokta ("gizli dosya" veya "." / "..") engelle */
  if (len > 0 && name[0] == '.') {
    name[0] = '_';
  }

  /* 5. Boş ad kontrolü — rastgele hex ID ata */
  len = strlen(name);
  if (len == 0) {
    uint32_t rnd = randombytes_random();
    snprintf(name, max_len, "file_%08x", rnd);
  }
}

/* PATCH: H-13 — downloads_dir_fd güvenlik doğrulaması */
/* H-3: fd üzerinden doğrula — TOCTOU engeli (lstat(path) vs openat(fd) farkı) */
// Real attack surface in practice: local FS dir (fstat/uid/0777)
static nox_err_t verify_downloads_dir_fd(int dir_fd) {
    struct stat st;
    if (fstat(dir_fd, &st) != 0)
        return NOX_ERR_IO;
    if (S_ISLNK(st.st_mode))
        return NOX_ERR_CONFIG;
    if (!S_ISDIR(st.st_mode))
        return NOX_ERR_CONFIG;
    if (st.st_uid != getuid())
        return NOX_ERR_CONFIG;
    /* M-6 FIX: Grup/dünya yazılabilir dizin, aynı makinedeki başka
     * kullanıcının transferi bozmasına (silme/EEXIST DoS) izin verir. */
    if ((st.st_mode & 0777) != 0700)
        return NOX_ERR_CONFIG;
    return NOX_OK;
}

/* ================================================================
 * TX DURUM YARDIMCILARI
 * ================================================================ */

/* Yalnızca transfer kaynaklarını bırakır; peer oturumuna dokunmaz. */
static void tx_file_reset(struct peer_session *ps) {
  if (ps->tx_file.fd >= 0) {
    close(ps->tx_file.fd);
    ps->tx_file.fd = -1;
  }
  if (ps->tx_file.plain_buf) {
    sodium_free(ps->tx_file.plain_buf);
    ps->tx_file.plain_buf = NULL;
  }
  sodium_memzero(&ps->tx_file, sizeof(ps->tx_file));
  ps->tx_file.fd = -1;
}

/* ST_FILE_TX → ST_ACTIVE. EPOLLOUT ilgisi event_loop tarafından, kuyruk
 * ve transfer durumuna göre bir sonraki turda güncellenir. */
static void tx_state_finish(struct app_state *state, struct peer_session *ps) {
  if (ps->state == ST_FILE_TX)
    (void)sm_dispatch(ps, state, EV_FILE_DONE);
}

/* Yerel/hafif hata: transferi iptal et, oturumu canlı tut. */
static void tx_abort_keep_session(struct app_state *state,
                                  struct peer_session *ps,
                                  const char *reason) {
  tx_file_reset(ps);
  tx_state_finish(state, ps);
  if (reason)
    ui_print_error(state, "%s", reason);
}

/* Fatal transport hatası: tüketilmiş nonce geri alınamaz; yarım/boş frame
 * kuyruktan düşürülemez. Tek güvenli çıkış oturumu kapatmaktır. */
static void tx_fatal_teardown(struct app_state *state, struct peer_session *ps,
                              const char *reason) {
  if (reason)
    ui_print_error(state, "%s", reason);
  (void)sm_dispatch(ps, state, EV_CRYPTO_FAIL);
}

/* C2: METADATA ve FILE chunk'larını ortak TX kuyruğuna şifreleyip commit
 * eder. Nonce yalnız burada tüketilir; kuyruk doluysa hiç şifreleme
 * yapılmaz. Dönüş kodları çağıranın politikasını belirler:
 *   NOX_OK          frame kuyrukta
 *   NOX_ERR_AGAIN   boş slot yok; nonce tüketilmedi
 *   NOX_ERR_CRYPTO  şifreleme hatası; nonce tüketilmedi
 *   NOX_ERR_IO      nonce tüketildi veya commit edilemedi → teardown
 */
static nox_err_t enqueue_file_frame(struct peer_session *ps,
                                    const uint8_t *pt, size_t pt_len) {
  if (!ps || !ps->session || ps->fd < 0)
    return NOX_ERR_NET;
  if (pt_len == 0 || pt_len > NOX_MAX_MSG_LEN)
    return NOX_ERR_PROTO;

  uint8_t *slot = frame_queue_reserve(ps);
  if (!slot)
    return NOX_ERR_AGAIN;

  /* H2: Header şifrelemeden ÖNCE kurulur; 13 byte ham wire kopyası AD olur. */
  struct frame_header fh = {
      .magic = NOX_FRAME_MAGIC,
      .type = NOX_MSG_FILE,
      .seq = ps->tx_seq,
      .len = (uint32_t)(pt_len + NOX_MAC_LEN),
  };
  frame_ad(&fh, slot);

  uint64_t nonce_before = atomic_load(&ps->session->tx.n);
  ssize_t ct_len = noise_encrypt(ps->session, slot, FRAME_HEADER_WIRE_SIZE,
                                 pt, pt_len, slot + FRAME_HEADER_WIRE_SIZE);
  if (ct_len != (ssize_t)fh.len) {
    uint64_t nonce_after = atomic_load(&ps->session->tx.n);
    bool nonce_consumed =
        (nonce_after != nonce_before) || (nonce_before == UINT64_MAX);
    return nonce_consumed ? NOX_ERR_IO : NOX_ERR_CRYPTO;
  }

  nox_err_t err =
      frame_queue_commit(ps, FRAME_HEADER_WIRE_SIZE + (size_t)ct_len);
  if (err != NOX_OK)
    return NOX_ERR_IO; /* nonce tüketildi, frame commit edilemedi */

  clock_gettime(CLOCK_MONOTONIC, &ps->last_active);
  return NOX_OK;
}

/* Tüm byte'lar commit edildi ve kuyruk boşaldıysa transferi bitir. */
static void tx_finish_if_drained(struct app_state *state,
                                 struct peer_session *ps) {
  if (!ps->tx_file.active)
    return;
  if (ps->tx_file.sent_bytes < ps->tx_file.total_size)
    return;
  if (!frame_queue_empty(ps))
    return;

  /* Son %100 yalnız kuyruk boşalınca: commit anında değil. */
  ui_print_progress(state, ps->tx_file.filename,
                    ps->tx_file.total_size,
                    ps->tx_file.total_size, true);
  ui_print_system(state, "[✓] Dosya gönderimi tamamlandı (%lu byte)",
                  (unsigned long)ps->tx_file.total_size);
  tx_file_reset(ps);
  tx_state_finish(state, ps);
}

/* ================================================================
 * DOSYA TRANSFER BAŞLANGICI (TX)
 * ================================================================ */

void file_transfer_start(struct app_state *state, const char *filepath) {
  struct peer_session *ps = ACTIVE_PEER(state);
  if (!ps) {
    ui_print_error(state, "Aktif bir bağlantı yok.");
    return;
  }

  /* Çevrimdışı dosya gönderimi desteklenmiyor */
  if (ps->fd < 0 || !ps->session) {
    ui_print_error(
        state,
        "Çevrimdışı dosyalar kuyruğa alınamaz. Aktif bir bağlantı gerekir.");
    return;
  }

  /* Zaten aktif bir dosya transferi var mı? */
  if (ps->tx_file.active) {
    ui_print_error(state, "Zaten aktif bir dosya transferi var.");
    return;
  }

  /* TX yalnızca ACTIVE'den başlar. ST_FILE_RX sırasında gönderim
   * başlatmak RX/TX durumlarını aynı anda temsil etmeye çalışırdı. */
  if (ps->state != ST_ACTIVE) {
    ui_print_error(state,
                   "Dosya gönderimi şu anda başlatılamaz (aktif transfer var).");
    return;
  }

  /* C2/Q3: METADATA tek kuyruğa girer. Kuyrukta bekleyen TEXT varsa
   * önce onlar yazılır; METADATA yalnız boş slot yoksa reddedilir. */
  if (frame_queue_free(ps) == 0) {
    ui_print_error(state,
        "Gönderim kuyruğu dolu — dosya transferini biraz sonra tekrar deneyin.");
    return;
  }

  /* Dosya path kopyası oluştur (basename mutate edebilir) */
  char path_copy[NOX_PATH_MAX];
  size_t path_len = strlen(filepath);
  if (path_len == 0 || path_len >= sizeof(path_copy)) {
    ui_print_error(state, "Geçersiz dosya yolu.");
    return;
  }
  memcpy(path_copy, filepath, path_len + 1);

  /* [CodeQL #1 — TOCTOU] ÖNCE aç, SONRA fstat ile kontrol et.
   * stat()+open() yerine open()+fstat() — stat/open yarışı kapanır.
   * CodeQL #10 cpp/path-injection: filepath kullanıcıdan geliyor (/file <path>).
   * O_NOFOLLOW yalnızca son bileşeni kapsar; ara dizin symlink'leri, sahiplik
   * ve hash↔gönderim arası içerik değişimi ayrıca doğrulanmaz. */
  assert(path_len > 0 && path_len < sizeof(path_copy));
  int file_fd = open(path_copy, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (file_fd < 0) {
    ui_print_error(state, "Dosya açılamadı: %s", strerror(errno));
    return;
  }

  struct stat st;
  if (fstat(file_fd, &st) != 0) {
    ui_print_error(state, "Dosya bilgisi alınamadı.");
    close(file_fd);
    return;
  }
  if (!S_ISREG(st.st_mode)) {
    ui_print_error(state, "Düzenli dosya değil.");
    close(file_fd);
    return;
  }

  /* TOCTOU koruması: hash hesaplama ve gönderim arasında dosya
   * değiştirilmesin. LOCK_SH (paylaşımlı kilit) yalnız işbirlikçi yazarlara
   * karşı koruma sağlar; truncate/büyüme garanti etmez (advisory flock). */
  if (flock(file_fd, LOCK_SH) != 0) {
    ui_print_error(state, "Dosya kilitlenemedi: %s", strerror(errno));
    close(file_fd);
    return;
  }

  /* Negatif veya sıfır boyut kontrolü + maksimum boyut */
  if (st.st_size <= 0) {
    ui_print_error(state, "Geçersiz dosya boyutu.");
    close(file_fd);
    return;
  }
  nox_err_t quota_err = file_transfer_check_quota((uint64_t)st.st_size);
  if (quota_err != NOX_OK) {
    NOX_WARN(LOG_MOD_NET, "dosya reddedildi: %s", nox_strerror(quota_err));
    ui_print_error(state,
        "Dosya çok büyük (maksimum %llu MB)",
        (unsigned long long)(NOX_MAX_FILE_SIZE / 1024 / 1024));
    close(file_fd);
    return;
  }

  /* basename al, sonra mutlak yolu hemen sil (crash/coredump koruması) */
  char *bname = basename(path_copy);
  char safe_name[256];
  size_t bname_len = strlen(bname);
  if (bname_len >= sizeof(safe_name))
    bname_len = sizeof(safe_name) - 1;
  memcpy(safe_name, bname, bname_len);
  safe_name[bname_len] = '\0';
  sodium_memzero(path_copy, sizeof(path_copy));

  /* Streaming BLAKE2b hash — dosyayı 4KB parçalarla hash'le
   * C-6 FIX: Hash'e file_size'ı dahil et — boyut yalan söylenirse hash uyuşmaz */
  crypto_generichash_state hash_st;
  if (crypto_generichash_init(&hash_st, NULL, 0, 32) != 0) {
    ui_print_error(state, "Hash state başlatılamadı");
    close(file_fd);
    return;
  }

  uint8_t size_buf[8];
  uint64_t fsize = (uint64_t)st.st_size;
  size_buf[0] = (uint8_t)(fsize >> 56); size_buf[1] = (uint8_t)(fsize >> 48);
  size_buf[2] = (uint8_t)(fsize >> 40); size_buf[3] = (uint8_t)(fsize >> 32);
  size_buf[4] = (uint8_t)(fsize >> 24); size_buf[5] = (uint8_t)(fsize >> 16);
  size_buf[6] = (uint8_t)(fsize >> 8);  size_buf[7] = (uint8_t)(fsize);
  if (crypto_generichash_update(&hash_st, size_buf, 8) != 0) {
    ui_print_error(state, "Hash güncellenemedi");
    sodium_memzero(size_buf, sizeof(size_buf));
    close(file_fd);
    return;
  }
  sodium_memzero(size_buf, sizeof(size_buf));

  uint8_t hash_buf[4096];
  for (;;) {
    ssize_t r = read(file_fd, hash_buf, sizeof(hash_buf));
    if (r < 0) {
      if (errno == EINTR)
        continue;
      ui_print_error(state, "Dosya okuma hatası: %s", strerror(errno));
      sodium_memzero(hash_buf, sizeof(hash_buf));
      close(file_fd);
      return;
    }
    if (r == 0)
      break;
    if (crypto_generichash_update(&hash_st, hash_buf, (size_t)r) != 0) {
      ui_print_error(state, "Hash güncellenemedi");
      sodium_memzero(hash_buf, sizeof(hash_buf));
      close(file_fd);
      return;
    }
  }
  sodium_memzero(hash_buf, sizeof(hash_buf));

  uint8_t file_hash[32];
  if (crypto_generichash_final(&hash_st, file_hash, 32) != 0) {
    ui_print_error(state, "Hash tamamlanamadı");
    sodium_memzero(file_hash, sizeof(file_hash));
    close(file_fd);
    return;
  }

  /* Dosya başına geri sar */
  if (lseek(file_fd, 0, SEEK_SET) == (off_t)-1) {
    ui_print_error(state, "Dosya işaretçisi sıfırlanamadı: %s", strerror(errno));
    sodium_memzero(file_hash, sizeof(file_hash));
    close(file_fd);
    return;
  }

  /* tx_file state'ini kur */
  sodium_memzero(&ps->tx_file, sizeof(ps->tx_file));
  ps->tx_file.active = true;
  ps->tx_file.fd = file_fd;
  ps->tx_file.total_size = (uint64_t)st.st_size;
  ps->tx_file.sent_bytes = 0;
  memcpy(ps->tx_file.hash, file_hash, 32);
  memcpy(ps->tx_file.filename, safe_name, bname_len + 1);
  /* file_hash burada sıfırlanmaz — METADATA copy’si için gerekli (CRITICAL-1) */

  /* D-1 FIX: Pre-allocated plain buffer (stack yerine) */
  ps->tx_file.plain_buf = sodium_malloc(4096);
  if (!ps->tx_file.plain_buf) {
    ui_print_error(state, "Bellek tahsisi başarısız");
    close(file_fd);
    sodium_memzero(&ps->tx_file, sizeof(ps->tx_file));
    ps->tx_file.fd = -1;
    return;
  }

  /*
   * METADATA frame'ini kuyruğa al:
   *   "METADATA\0" (9) + filename (256) + size (8) + hash (32) = 305 byte
   */
  uint8_t meta[305];
  memset(meta, 0, sizeof(meta));
  memcpy(meta, "METADATA", 9);
  memcpy(meta + 9, safe_name, bname_len + 1);
  uint64_t net_size = ps->tx_file.total_size;
  /* Big-endian encode */
  meta[265] = (uint8_t)(net_size >> 56);
  meta[266] = (uint8_t)(net_size >> 48);
  meta[267] = (uint8_t)(net_size >> 40);
  meta[268] = (uint8_t)(net_size >> 32);
  meta[269] = (uint8_t)(net_size >> 24);
  meta[270] = (uint8_t)(net_size >> 16);
  meta[271] = (uint8_t)(net_size >> 8);
  meta[272] = (uint8_t)(net_size);
  memcpy(meta + 273, ps->tx_file.hash, 32);
  sodium_memzero(file_hash, sizeof(file_hash));

  nox_err_t meta_err = enqueue_file_frame(ps, meta, sizeof(meta));
  sodium_memzero(meta, sizeof(meta));

  if (meta_err != NOX_OK) {
    if (meta_err == NOX_ERR_IO) {
      tx_fatal_teardown(
          state, ps,
          "Metadata şifreleme/gönderim hatası (nonce tüketildi).");
    } else {
      tx_file_reset(ps);
      ui_print_error(state,
          "Metadata kuyruğa alınamadı — dosya transferi başlatılamadı.");
    }
    return;
  }

  /* Metadata commit edildi; artık transfer durumu ST_FILE_TX olmalı.
   * Başarısız dispatch (beklenmez) sırayı yarım bırakacağı için oturumu
   * fail-closed kapat. */
  if (sm_dispatch(ps, state, EV_FILE_START) != NOX_OK) {
    ui_print_error(state, "Dosya transferi durumu başlatılamadı.");
    (void)sm_dispatch(ps, state, EV_CRYPTO_FAIL);
    return;
  }

  /* C2: kuyruğu ilk kez uyandır. Kuyruk/transfer aktif oldukça event_loop
   * EPOLLOUT ilgisini açık tutar. */
  if (frame_queue_arm_tx(state, ps) != NOX_OK)
    return;

  ui_print_system(state, "[*] Dosya transferi başlatıldı: %s (%lu byte)",
                  safe_name, (unsigned long)ps->tx_file.total_size);
}

/* ================================================================
 * DOSYA PARÇASI GÖNDERİMİ (TX HANDLER)
 * ================================================================ */

void file_transfer_handle_tx(struct app_state *state, struct peer_session *ps) {
  if (!ps || ps->fd < 0)
    return;
  if (!ps->tx_file.active)
    return;
  if (!ps->tx_file.plain_buf || ps->tx_file.fd < 0) {
    tx_abort_keep_session(state, ps,
                          "Dosya gönderimi başarısız: transfer durumu tutarsız.");
    return;
  }

  /* Önceki turlarda tüm byte'lar commit edildi; kuyruk boşaldıysa bitir. */
  tx_finish_if_drained(state, ps);
  if (!ps->tx_file.active)
    return;

  /* Kuyrukta boş slot kaldıkça dosyadan oku, şifrele ve commit et.
   * sent_bytes commit anında ilerler; sokete yazılmayı beklemez. */
  while (frame_queue_free(ps) > 0 &&
         ps->tx_file.sent_bytes < ps->tx_file.total_size) {
    /* 3.KRITIK FIX: TX ilan edilen boyuttan fazla okumamalı.
     * total_size - sent_bytes = remaining ile sınırla; dosya transfer
     * sırasında büyürse semantik mismatch olur. flock LOCK_SH başka
     * yazarı engeller ama TOCTOU/growth'e karşı remaining cap şart. */
    size_t remaining =
        (size_t)(ps->tx_file.total_size - ps->tx_file.sent_bytes);
    size_t to_read = remaining < 4096U ? remaining : 4096U;
    ssize_t r = read(ps->tx_file.fd, ps->tx_file.plain_buf, to_read);
    if (r < 0) {
      if (errno == EINTR)
        continue;
      sodium_memzero(ps->tx_file.plain_buf, 4096);
      tx_abort_keep_session(state, ps,
                            "Dosya gönderimi başarısız: yerel dosya okunamadı.");
      return;
    }
    if (r == 0) {
      sodium_memzero(ps->tx_file.plain_buf, 4096);
      /* M-8 FIX: Gönderim sırasında beklenenden erken EOF — dosya kısaldı.
       * Hash doğrulanamaz; busy loop'a düşmemek için transfer iptal edilir. */
      tx_abort_keep_session(state, ps,
                            "Dosya gönderimi başarısız: dosya beklenenden erken bitti.");
      return;
    }

    nox_err_t err = enqueue_file_frame(ps, ps->tx_file.plain_buf, (size_t)r);
    sodium_memzero(ps->tx_file.plain_buf, 4096);

    if (err == NOX_ERR_AGAIN) {
      /* Savunmacı: reserve/commit arasında slot kaybolduysa read()
       * offset'i ilerlemiştir. Chunk'ı atlamamak için geri sar; geri
       * sarılamazsa transferi iptal et (nonce tüketilmedi). */
      if (lseek(ps->tx_file.fd, -(off_t)r, SEEK_CUR) == (off_t)-1) {
        tx_abort_keep_session(
            state, ps,
            "Dosya gönderimi başarısız: okuma konumu geri alınamadı.");
        return;
      }
      break;
    }
    if (err == NOX_ERR_IO) {
      tx_fatal_teardown(
          state, ps,
          "Dosya gönderimi başarısız: şifreleme hatası (nonce tüketildi).");
      return;
    }
    if (err != NOX_OK) {
      tx_abort_keep_session(state, ps,
                            "Dosya gönderimi başarısız: şifreleme hatası.");
      return;
    }

    ps->tx_file.sent_bytes += (uint64_t)r;
    /* %100 yalnızca son chunk commit edilip kuyruk boşaldığında basılır
     * (tx_finish_if_drained); bu dalda sent_bytes < total_size iken basılmaz. */
    if (ps->tx_file.sent_bytes < ps->tx_file.total_size) {
      ui_print_progress(state, ps->tx_file.filename,
                        ps->tx_file.sent_bytes,
                        ps->tx_file.total_size, true);
    }
  }

  /* Son chunk bu turda commit edildiyse kuyruk henüz doludur; EV_FILE_DONE
   * bir sonraki flush sonrası verilir. */
  tx_finish_if_drained(state, ps);
}

/* ================================================================
 * DOSYA ALIMI VE YAZIMI (RX HANDLER)
 * ================================================================ */

/* Partial write korumalı dosya yazma */
// Real attack surface in practice: local FS write (EINTR loop)
static nox_err_t write_to_file(int fd, const uint8_t *data, size_t len) {
  size_t written = 0;
  while (written < len) {
    ssize_t w = write(fd, data + written, len - written);
    if (w < 0) {
      if (errno == EINTR)
        continue;
      return NOX_ERR_IO;
    }
    if (w == 0)
      return NOX_ERR_IO;
    written += (size_t)w;
  }
  return NOX_OK;
}


// Real attack surface in practice: local FS (TOCTOU, O_EXCL|O_NOFOLLOW)
static nox_err_t open_recv_file(struct app_state *state,
                                 struct peer_session *ps,
                                 const char *safe_name,
                                 int *fd_out)
{
    /* safe_name "/" icermemeli */
    if (strchr(safe_name, '/') || strchr(safe_name, '\\')) {
        NOX_ERROR(LOG_MOD_MAIN, "safe_name hala path ayirici iceriyor: %s", safe_name);
        return NOX_ERR_CONFIG;
    }

    /* H-3: fd üzerinden doğrula — TOCTOU engeli */
    if (state->downloads_dir_fd >= 0) {
        if (verify_downloads_dir_fd(state->downloads_dir_fd) != NOX_OK) {
            NOX_ERROR(LOG_MOD_MAIN, "downloads_dir_fd güvenlik doğrulaması başarısız");
            return NOX_ERR_CONFIG;
        }
    } else {
        NOX_ERROR(LOG_MOD_MAIN, "downloads_dir_fd gecersiz");
        return NOX_ERR_CONFIG;
    }

    char local_name[300];
    int n = snprintf(local_name, sizeof(local_name), "received_%s", safe_name);
    if (n < 0 || (size_t)n >= sizeof(local_name))
        return NOX_ERR_CONFIG;

    /* PATCH: HIGH‑3 — O_NOFOLLOW ile sembolik link takibini engelle */
    int fd = openat(state->downloads_dir_fd, local_name,
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                    0600);
    if (fd < 0) {
        if (errno == EEXIST) {
            uint32_t rnd = randombytes_random();
            int _n2 = snprintf(local_name, sizeof(local_name), "received_%s.%08x", safe_name, rnd);
            if (_n2 < 0 || (size_t)_n2 >= sizeof(local_name)) return NOX_ERR_CONFIG;
            fd = openat(state->downloads_dir_fd, local_name,
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                        0600);
        }
        if (fd < 0) return NOX_ERR_IO;
    }

    /* B-1 FIX: Gerçek dosya adını rx_file struct'ına kaydet
     * Truncation guard: local_name her zaman <300 (264/273), rx_file.local_name 300 — eşit.
     * Yine de gelecekte header değişirse sessiz truncate olmasın: snprintf + static assert. */
    NOX_STATIC_ASSERT(sizeof(ps->rx_file.local_name) >= 300, "rx_file.local_name <300 — truncation riski");
    int _ln = snprintf(ps->rx_file.local_name, sizeof(ps->rx_file.local_name), "%s", local_name);
    if (_ln < 0 || (size_t)_ln >= sizeof(ps->rx_file.local_name)) {
        /* Truncate olursa yanlış dosyayı sileriz — yarım dosya diskte kalır */
        unlinkat(state->downloads_dir_fd, local_name, 0);
        close(fd);
        return NOX_ERR_CONFIG;
    }

    *fd_out = fd;
    return NOX_OK;
}

// Real attack surface in practice: untrusted FILE frame (METADATA+DATA, disk write)
/* H3: `pt` çözülmüş düz metindir (event_loop, ps->rx_pt_buf). Sahiplik
 * çağıranda; bu fonksiyon yalnız tüketir, ASLA serbest bırakmaz.
 * pt_len == 0 → AEAD doğrulaması başarısız (eski decrypt fail yolu).
 * Kural: kullan → sıfırla → dispatch (dispatch cleanup'ı tetikleyebilir). */
nox_hardbool_t file_transfer_handle_rx(struct app_state *state, struct peer_session *ps,
                                         uint8_t *pt, uint32_t pt_len) {
  if (pt_len > NOX_MAX_MSG_LEN || (pt_len > 0 && !pt)) {
    ui_print_error(state, "Gecersiz payload uzunlugu: %u", pt_len);
    return false;
  }

  nox_hardbool_t is_metadata = 0;
  if (pt_len == 0) {
    if (ps->rx_file.active) {
      NOX_WARN(LOG_MOD_NET, "FILE decrypt fail — transfer abort, seq=%u", ps->rx_seq);
      ui_print_error(state, "Hata: Akran bağlantısında geçersiz sıra numarası algılandı (Replay Attack veya paket kaybı)!");
      goto rx_abort;
    } else {
      NOX_WARN(LOG_MOD_NET, "FILE decrypt fail outside transfer — seq=%u", ps->rx_seq);
      ui_print_error(state, "Hata: Akran bağlantısında geçersiz sıra numarası algılandı (Replay Attack veya paket kaybı)!");
      return true;
    }
  }

  /* T-04/K-29 FIX: sniff yalnız RX aktif DEĞİLKEN çalışır. Aktif RX'te
   * her FILE frame'i veridir; 305 byte'lık dürüst bir chunk "METADATA" ile
   * başlayabilir. Eski sıra (sniff → active abort) uzak peer'a tek bir
   * 305-hizalı chunk ile transferi iptal ettirme (DoS) imkânı veriyordu.
   * Gerçek duplicate METADATA ayrımı wire v2'de subtype ile yapılacak —
   * TODO §7.1. Şimdilik v1'de active RX'te gelen frame daima data sayılır. */
  is_metadata = (!ps->rx_file.active && pt_len == 305 &&
                 sodium_memcmp(pt, "METADATA", 9) == 0);
  if (is_metadata) {
    /* TX sırasında yeni RX başlatma: mevcut state machine TX+RX'i aynı
     * anda temsil etmiyor. Geçişi reddet ve hiçbir dosya açma. */
    if (ps->state != ST_ACTIVE) {
      NOX_WARN(LOG_MOD_NET,
               "RX METADATA reddedildi: peer state=%s (TX/RX çakışması)",
               sm_state_name(ps->state));
      ui_print_error(state,
                     "Dosya alımı başlatılamadı: şu anda aktif bir gönderim var.");
      rx_pt_zero(ps);
      return true;
    }

    /* Yeni dosya transferi (Metadata) */
    char safe_name[256];
    size_t name_len = strnlen((const char *)pt + 9, 255);
    memcpy(safe_name, pt + 9, name_len);
    safe_name[name_len] = '\0';
    sanitize_filename(safe_name, sizeof(safe_name));

    uint64_t net_size =
        ((uint64_t)pt[265] << 56) | ((uint64_t)pt[266] << 48) |
        ((uint64_t)pt[267] << 40) | ((uint64_t)pt[268] << 32) |
        ((uint64_t)pt[269] << 24) | ((uint64_t)pt[270] << 16) |
        ((uint64_t)pt[271] << 8) | ((uint64_t)pt[272]);

    /* Dosya boyut sınırı kontrolü */
    nox_err_t quota_err = file_transfer_check_quota(net_size);
    if (net_size == 0 || quota_err != NOX_OK) {
      if (quota_err != NOX_OK)
        NOX_WARN(LOG_MOD_NET, "gelen dosya reddedildi: %s",
                 nox_strerror(quota_err));
      ui_print_error(state,
                     "Gelen dosya reddedildi: Geçersiz veya çok büyük dosya boyutu (%lu byte)",
                     (unsigned long)net_size);
    } else {
      /* H-12 FIX: Disk alan kontrolü — %110 alan gerekli */
      struct statvfs vfs;
      if (fstatvfs(state->downloads_dir_fd, &vfs) != 0) {
        ui_print_error(state, "Disk alanı kontrol edilemedi");
      } else {
        uint64_t avail = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
        uint64_t required = net_size + (net_size / 10);  /* %110 */
        if (avail < required) {
          ui_print_error(state,
                         "Yetersiz disk alanı: %lu byte gerekli, %lu byte mevcut",
                         (unsigned long)required, (unsigned long)avail);
        } else {
          uint8_t file_hash[32];
          memcpy(file_hash, pt + 273, 32);
          if (sodium_is_zero(file_hash, 32)) {
            NOX_WARN(LOG_MOD_MAIN, "METADATA hash sıfır — sahte/bozuk frame reddedildi");
            ui_print_error(state, "Gelen METADATA reddedildi (geçersiz hash)");
            sodium_memzero(file_hash, sizeof(file_hash));
            /* H3: return öncesi plaintext sıfırla */
            rx_pt_zero(ps);
            return true;
          }

          int file_fd = -1;
          /* Memzero öncesi: open_recv_file local_name'i temiz struct'a yazar */
          sodium_memzero(&ps->rx_file, sizeof(ps->rx_file));
          nox_err_t err = open_recv_file(state, ps, safe_name, &file_fd);
          if (err == NOX_OK && file_fd >= 0) {
            ps->rx_file.active = true;
            ps->rx_file.fd = file_fd;
            ps->rx_file.expected_size = net_size;
            ps->rx_file.received_bytes = 0;
            clock_gettime(CLOCK_MONOTONIC, &ps->rx_file.last_chunk_ts);
            memcpy(ps->rx_file.expected_hash, file_hash, 32);
            strncpy(ps->rx_file.filename, safe_name, 255);
            ps->rx_file.filename[255] = '\0';

            /* H3: metadata tüketildi — dispatch öncesi sıfırla */
            rx_pt_zero(ps);
            sm_dispatch(ps, state, EV_FILE_RX_START);

            if (crypto_generichash_init(&ps->rx_file.hash_state, NULL, 0, 32) != 0) {
              /* M-F3 FIX: inline temizlik unlinkat'i atliyordu — hash_init
               * OOM'unda yarim dosya kalici orphan oluyordu. rx_abort ortak
               * temizlik: close + unlinkat + EV_FILE_DONE (+ RX pt sıfırlama). */
              ui_print_error(state, "Hash state başlatılamadı");
              goto rx_abort;
            }

            /* C-6 FIX: Hash'e file_size dahil et — sender boyut yalan söylerse hash uyuşmaz */
            uint8_t size_hdr[8];
            size_hdr[0] = (uint8_t)(net_size >> 56); size_hdr[1] = (uint8_t)(net_size >> 48);
            size_hdr[2] = (uint8_t)(net_size >> 40); size_hdr[3] = (uint8_t)(net_size >> 32);
            size_hdr[4] = (uint8_t)(net_size >> 24); size_hdr[5] = (uint8_t)(net_size >> 16);
            size_hdr[6] = (uint8_t)(net_size >> 8);  size_hdr[7] = (uint8_t)(net_size);
            if (crypto_generichash_update(&ps->rx_file.hash_state, size_hdr, 8) != 0) {
              /* M-F3 FIX: yukarıdaki gerekçeyle rx_abort (unlinkat dahil) */
              ui_print_error(state, "Hash güncellenemedi");
              sodium_memzero(size_hdr, sizeof(size_hdr));
              goto rx_abort;
            }
            sodium_memzero(size_hdr, sizeof(size_hdr));

            ui_print_system(state, "[⬇] Gelen dosya: %s (%lu byte)", safe_name,
                            (unsigned long)net_size);
          } else {
            ui_print_error(state, "Gelen dosya (%s) oluşturulamadı", safe_name);
          }
        }
      }
    }
  } else if (ps->rx_file.active) {
    /* Underflow koruması */
    if (ps->rx_file.received_bytes > ps->rx_file.expected_size) {
      NOX_ERROR(LOG_MOD_MAIN, "received_bytes > expected_size — state bozuk");
      goto rx_abort;
    }

    size_t remaining = ps->rx_file.expected_size - ps->rx_file.received_bytes;
    if (remaining == 0) {
      NOX_WARN(LOG_MOD_MAIN, "Dosya tamamlandı ama chunk gelmeye devam ediyor");
      goto rx_abort;
    }

    size_t write_len = ((size_t)pt_len > remaining) ? remaining : (size_t)pt_len;

    if (write_to_file(ps->rx_file.fd, pt, write_len) != NOX_OK) {
      goto rx_abort;
    }

    if (crypto_generichash_update(&ps->rx_file.hash_state, pt, write_len) != 0) {
      NOX_ERROR(LOG_MOD_MAIN, "Hash güncellenemedi — chunk reddedildi");
      goto rx_abort;
    }
    ps->rx_file.received_bytes += write_len;
    clock_gettime(CLOCK_MONOTONIC, &ps->rx_file.last_chunk_ts);

    if (ps->rx_file.received_bytes >= ps->rx_file.expected_size) {
      /* C-6 FIX: boyut tutarlılığı kontrolü — yukarıdaki >= abort'u nedeniyle
       * bu dal tekrar niteliğindedir (erişilemez). */
      if (ps->rx_file.received_bytes != ps->rx_file.expected_size) {
        NOX_WARN(LOG_MOD_MAIN, "received_bytes(%lu) != expected_size(%lu)",
                 (unsigned long)ps->rx_file.received_bytes,
                 (unsigned long)ps->rx_file.expected_size);
        goto rx_abort;
      }

      uint8_t final_hash[32];
      if (crypto_generichash_final(&ps->rx_file.hash_state, final_hash, 32) != 0) {
        NOX_ERROR(LOG_MOD_MAIN, "Hash tamamlanamadı");
        rx_pt_zero(ps);
        unlinkat(state->downloads_dir_fd, ps->rx_file.local_name, 0);
        if (ps->rx_file.fd >= 0) { close(ps->rx_file.fd); ps->rx_file.fd = -1; }
        sodium_memzero(&ps->rx_file, sizeof(ps->rx_file));
        ps->rx_file.fd = -1;
        sm_dispatch(ps, state, EV_FILE_DONE);
        return true;
      }

      /* PATCH: HIGH‑1 — fd kapatıldıktan hemen sonra -1 yap */
      /* M-7 FIX: Hash bellektedir; close() öncesi fsync çağrılır, başarısızlık
       * yalnızca WARN verilir ve dosya yine başarılı sayılır. */
      if (ps->rx_file.fd >= 0) {
          if (fsync(ps->rx_file.fd) != 0)
              NOX_WARN(LOG_MOD_MAIN, "dosya fsync başarısız: %s", strerror(errno));
          close(ps->rx_file.fd);
          ps->rx_file.fd = -1;
      }

      /* C-1 FIX: memcmp -> sodium_memcmp (sabit zamanlı) */
      if (sodium_memcmp(final_hash, ps->rx_file.expected_hash, 32) == 0) {
        /* M-7 FIX: dizin fsync çağrılır; başarısızlık WARN ile uyarılır,
         * kalıcılık garanti edilmez. */
        if (state->downloads_dir_fd >= 0 && fsync(state->downloads_dir_fd) != 0)
            NOX_WARN(LOG_MOD_MAIN, "downloads dizin fsync başarısız: %s",
                     strerror(errno));
        ui_print_system(state, "[✓] Dosya başarıyla alındı: %s",
                        ps->rx_file.filename);
      } else {
        /* B-1 FIX: unlinkat kullan */
        unlinkat(state->downloads_dir_fd, ps->rx_file.local_name, 0);
        ui_print_error(state, "HATA: Alinan dosyanin (%s) hash'i uyusmuyor!", ps->rx_file.filename);
      }

      sodium_memzero(&ps->rx_file, sizeof(ps->rx_file));
      /* A-1 FIX: fd'yi -1 yap (sodium_memzero sonrası 0 olur) */
      ps->rx_file.fd = -1;
      /* H3: dispatch öncesi plaintext sıfırla */
      rx_pt_zero(ps);
      sm_dispatch(ps, state, EV_FILE_DONE);
    } else {
      ui_print_progress(state, ps->rx_file.filename,
                        ps->rx_file.received_bytes,
                        ps->rx_file.expected_size, false);
    }
  }

  /* H3: başarılı tüketim — sıfırla, sahiplik çağıranda */
  rx_pt_zero(ps);
  return true;

rx_abort:
  /* PATCH: HIGH‑1 — kapat ve geçersiz kıl */
  if (ps->rx_file.fd >= 0) {
      close(ps->rx_file.fd);
      ps->rx_file.fd = -1;
  }
  /* B-1 FIX: unlinkat ile doğru dosyayı sil */
  if (state->downloads_dir_fd >= 0 && ps->rx_file.local_name[0] != '\0') {
    unlinkat(state->downloads_dir_fd, ps->rx_file.local_name, 0);
  }
  ui_print_error(state, "Transfer iptal edildi ve yarım kalan dosya silindi.");
  sodium_memzero(&ps->rx_file, sizeof(ps->rx_file));
  ps->rx_file.fd = -1;
  /* H3: dispatch öncesi plaintext sıfırla */
  rx_pt_zero(ps);
  sm_dispatch(ps, state, EV_FILE_DONE);
  return true;
}

/* A FIX: chunk timeout predikati — saf, saat enjekte edilebilir.
 * Caller CLOCK_MONOTONIC timespec ile besler (M-12 kalıbı). NULL → false. */
bool file_transfer_chunk_expired(const struct timespec *last,
                                 const struct timespec *now,
                                 long timeout_sec) {
  if (!last || !now)
    return false;
  return (now->tv_sec - last->tv_sec) > timeout_sec;
}

/* ================================================================
 * TEMİZLİK (CLEANUP)
 * ================================================================ */

void file_transfer_cleanup(struct app_state *state) {
  for (unsigned i = 0; i < NOX_MAX_PEERS; i++) {
    struct peer_session *ps = &state->peers[i];

    if (ps->tx_file.active) {
      if (ps->tx_file.fd >= 0) {
        close(ps->tx_file.fd);
        ps->tx_file.fd = -1;
      }
      if (ps->tx_file.plain_buf) {
        sodium_free(ps->tx_file.plain_buf);
      }
      sodium_memzero(&ps->tx_file, sizeof(ps->tx_file));
      ps->tx_file.fd = -1;
      ui_print_error(state, "Bağlantı koptuğu için dosya gönderimi iptal edildi.");
    }

    if (ps->rx_file.active) {
      if (ps->rx_file.fd >= 0) {
        close(ps->rx_file.fd);
        ps->rx_file.fd = -1;
      }
      if (state->downloads_dir_fd >= 0 && ps->rx_file.local_name[0] != '\0') {
        unlinkat(state->downloads_dir_fd, ps->rx_file.local_name, 0);
      }
      sodium_memzero(&ps->rx_file, sizeof(ps->rx_file));
      ps->rx_file.fd = -1;
      ui_print_error(state, "Bağlantı koptuğu için dosya alımı iptal edildi ve yarım kalan dosya silindi.");
    }
  }
}
