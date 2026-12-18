# Noxtor-CLI Fuzzing Rehberi ve Yol Haritası

Bu belgede projedeki fuzzer altyapısı, aktif olarak fuzz edilen fonksiyonlar ve gelecekte eklenmesi planlanan hedefler listelenmiştir.

---

## 1. Aktif Fuzz Hedefleri

Şu anda aktif olarak fuzz edilen fonksiyonlar:

*   **`frame_header_decode(const uint8_t *wire, struct frame_header *hdr)`**
    *   **Dosya:** `src/network.c`
    *   **Harness:** `fuzz/fuzz_frame_decode.c`
    *   **Açıklama:** Ağ soketinden gelen ilk 13 byte'lık ham veriyi (magic, type, seq, len) ayrıştırır. Paket sınırlarını ve protokol bütünlüğünü denetler.
    *   **Amaç:** Geçersiz paket boyutları, yanlış magic değerleri veya beklenmedik byte dizilimlerinde ASan/UBSan crash'lerini yakalamak.

*   **`sanitize_filename(char *name, size_t max_len)`**
    *   **Dosya:** `src/file_transfer.c`
    *   **Harness:** `fuzz/fuzz_sanitize.c`
    *   **Açıklama:** Dosya transferi sırasında karşı taraftan gelen dosya adlarını ayrıştırıp temizler.
    *   **Amaç:** Path traversal (örneğin dosya adında `../` geçmesi) ve buffer overflow açıklarını engellemek.

*   **`arena_alloc` / `arena_restore` / `arena_check_canary` (Secure Memory Arena)**
    *   **Dosya:** `src/arena.c`
    *   **Harness:** `fuzz/fuzz_arena.c`
    *   **Açıklama:** Kriptografik anahtarların saklandığı mmap + mlock (MAP_LOCKED kaldırıldı — tek gerçek mlock, prefault garantisi zayıf) tabanlı secure bellek yöneticisini test eder.
    *   **Amaç:** Ardışık bellek ayırma, geri yükleme ve canary doğrulaması sırasında oluşabilecek hizalama (alignment) hatalarını, integer overflow veya canary sızma açıklarını tespit etmek.

*   **`process_line(struct app_state *state, const char *line)`**
    *   **Dosya:** `src/stdin_handler.c`
    *   **Harness:** `fuzz/fuzz_stdin.c`
    *   **Açıklama:** Kullanıcının veya otomasyon arayüzünün terminale girdiği komut satırlarını (`/msg`, `/add`, `/connect` vb.) ayrıştırır ve ilgili modüllere yönlendirir.
    *   **Amaç:** Hatalı boşluklar, kontrol karakterleri veya aşırı uzun parametrelerin neden olabileceği parser çökmelerini (crash) tespit etmek.

*   **`file_transfer_handle_rx(struct app_state *state, struct peer_session *ps, uint8_t *pt, uint32_t pt_len)`**
    *   **Dosya:** `src/file_transfer.c`
    *   **Harness:** `fuzz/fuzz_file_transfer.c`
    *   **Açıklama:** Dosya transferi sırasında karşı taraftan gelen düz metin payload'ı (METADATA veya veri bloğu) işler: dosya adı sanitize + disk yazımı + hash doğrulaması. Şifre çözme bu fonksiyonda **değil**, `event_loop`'taki AEAD katmanında yapılır; harness'a çözülmüş `pt` verilir.
    *   **Amaç:** Dosya metadata ayrıştırma mantığında, hash kontrollerinde veya disk yazma işlemlerinde oluşabilecek olası buffer overflow, integer overflow veya mantıksal hataları yakalamak.

*   **`process_stdin_events(struct app_state *state)`**
    *   **Dosya:** `src/stdin_handler.c`
    *   **Harness:** `fuzz/fuzz_stdin_events.c`
    *   **Açıklama:** Standart girdiden (non-blocking) gelen asenkron veri akışını okur, dinamik olarak büyüyen bir buffer'da tamponlar ve satır satır bölerek `process_line` parser'ına yönlendirir.
    *   **Amaç:** Satır parçalama mantığındaki sınır durumları (`\n`, `\r` konumları), tamponun dinamik büyütülmesi / yeniden konumlandırılması ve kısmi (partial) okuma durumlarında oluşabilecek bellek bozulmalarını veya mantıksal hataları yakalamak.

*   **Tor Control Response Parser (`ctrl_read_line` / `ctrl_read_response`)**
    *   **Dosya:** `src/network.c`
    *   **Harness:** `fuzz/fuzz_ctrl.c`
    *   **Açıklama:** Tor Control Portundan gelen durum ve bootstrap el sıkışma yanıtlarını (`250`, `510` vb.) satır tabanlı okur ve doğrular.
    *   **Amaç:** Tor kontrol soketinden dönebilecek kötü niyetli veya biçimsiz yanıtların arabellek taşması, sonsuz döngü veya mantıksal çökmelere yol açmasını engellemek.

*   **SOCKS5 Response Parser (`socks5_connect` response phase)**
    *   **Dosya:** `src/network.c`
    *   **Harness:** `fuzz/fuzz_socks5.c`
    *   **Açıklama:** SOCKS5 proxy (Tor) el sıkışma yanıtlarını (`VER`, `REP`, `ATYP` ve domain/IP uzunlukları) okur, doğrular ve arta kalan veriyi arabellekten temizler.
    *   **Amaç:** SOCKS5 yanıtlarında gelebilecek hatalı uzunluk bilgileri (domain length) veya tanımsız adres tiplerinin (ATYP) yol açabilecek bellek sınır aşımlarını test etmek.

*   **Noise XX State Machine (`handshake_read`)**
    *   **Dosya:** `src/noise.c`
    *   **Harness:** `fuzz/fuzz_handshake.c`
    *   **Açıklama:** Noise XX el sıkışma mesajlarını (`msg0` / `msg1` / `msg2`) çözen state machine'in parser dayanıklılığını test eder. Girdinin ilk byte'ı kontrol bayrağıdır: initiator/responder, msg_index başlangıcı (0..3; 3 = invalid → STATE error), remote key injection. Production prologue (`"Live Libre or Die"`, `src/noise.c`) kullanılarak code path eşleşmesi sağlanır.
    *   **Amaç:** Truncation, length overflow, malformed token sırası, rastgele remote key, invalid msg_index gibi durumlarda DH hesaplama, MixKey/MixHash, AEAD decrypt ve state machine'in hata yollarının UB / OOB / leak üretmediğini doğrulamak.

*   **Onion claim parse zinciri (`crypto_onion_pubkey` / `crypto_onion_verify`)**
    *   **Dosya:** `src/crypto.c`, `src/network.c` (`validate_onion_address` zinciri)
    *   **Harness:** `fuzz/fuzz_onion_bind.c`
    *   **Açıklama:** v3 onion adres parse (uzunluk + `.onion` suffix + base32 decode + version `0x03` + SHA3-256 checksum) ve tam claim parse (pubkey çıkarımı + Ed25519 imza doğrulaması). Girdi düzeni: `[0..31]` static_pub, `[32..95]` sig, `[96..n]` adres string'i.
    *   **Amaç:** Malformed adres/claim girdilerinde fonksiyonların crash/UB yerine yalnızca `NOX_OK` / `NOX_ERR_*` dönmesini doğrulamak.

---

## 2. Diferansiyel ve İkinci Oracle

*   **`noise_encrypt` / `noise_decrypt` — noise-c referansı**
    *   **Harness:** `tests/fuzz_noise_differential.c`
    *   **Referans:** noise-c commit `cfe25410979a87391bb9ac8d4d4bef64e9f268c6` (sabit);
        kurulum öneki `NOISE_C_PREFIX`, varsayılan `/usr/local`. noise-c autotools kullanır
        (`autogen.sh` + `configure`), kurulum adımları CI workflow'undadır.
    *   **Çalıştırma:** `make differential` (karşılaştırma), `make differential-gate`
        (taze derleme + kanıt kaydı; uyuşmazlıkta exit≠0).
    *   **CI:** `.github/workflows/differential.yml` — main push, noise ile ilgili
        PR'lar, haftalık cron ve manuel tetikleme.

*   **Noise\* (HACL*) — ikinci oracle spike**
    *   **Harness:** `tests/noise_star_handshake_spike.c`; çalıştırma: `make noise-star-spike`.
    *   HACL* repoya girmez; `scripts/build-noise-star.sh` ile pin `349b052` kurulur.
    *   **Zorunlu kapı değil** — ikinci oracle değerlendirmesidir.

---

## 3. Gelecek Yol Haritası

*   `[ ]` Yeni planlanan hedef yok; aktif hedefler §1'de, diferansiyel kapı §2'de.
*   Not: `fuzz/fuzz_noise.c` dosyası repoda mevcuttur ancak `Makefile`'daki
    `fuzz` hedefi kapsamına **dahil değildir** (10 hedefin listesi `Makefile`'da);
    bağlanana kadar aktif fuzz hedefi sayılmaz.

---

## 4. Çalıştırma Talimatları

### Ön Hazırlık
AFL++'ın crash'leri gecikmesiz yakalayabilmesi için çekirdek dump mekanizmasını yapılandırın:
```bash
sudo sh -c "echo core > /proc/sys/kernel/core_pattern"
```

### Derleme ve Fuzzing
```bash
make fuzz                    # Tüm fuzzer hedeflerini derler (ASan/UBSan etkin)

make fuzz-run                # frame_header_decode fuzzing'i başlatır
make fuzz-run-sanitize       # sanitize_filename fuzzing'i başlatır
make fuzz-run-arena          # secure_arena fuzzing'i başlatır
make fuzz-run-stdin          # stdin parser fuzzing'i başlatır
make fuzz-run-file_transfer  # file_transfer alıcısı fuzzing'i başlatır
make fuzz-run-stdin_events   # stdin olay akışı ve tamponlama fuzzing'i başlatır
make fuzz-run-ctrl           # Tor kontrol protokolü fuzzer'ını başlatır
make fuzz-run-socks5         # socks5 protokol fuzzer'ını başlatır
make fuzz-run-handshake      # Noise XX state machine (handshake_read) fuzzer'ını başlatır
make fuzz-run-onion_bind     # Onion claim parse zinciri fuzzer'ını başlatır
make differential            # noise-c referansıyla bayt-bayt karşılaştırma
make differential-gate       # kanıt kaydı üretir; uyuşmazlıkta exit≠0 (CI kapısı)
make noise-star-spike        # opsiyonel HACL* ikinci oracle (HACL* kurulu olmalı)
```
