# Build Hedefleri

## Hızlı Referans

| Komut | Ne yapar | Ne zaman kullan |
|-------|----------|-----------------|
| `make` / `make debug` | ASan + UBSan açık, `-O0`, debug sembolleri | Günlük geliştirme |
| `make release` | `-O2 -fhardened -DNDEBUG`; **Linux x86'da** CET + Shadow Stack, **Android'de CET yok** | Dağıtım binary'si |
| `make android release` | Android/arm64 profili: Landlock + uygulama seccomp yok, x86 asm yok | Termux / arm64 |
| `make test` | `tests/test_*.c` süitleri (legacy `test_seccomp.c`, `cbmc_*`, `fuzz_*`, spike ve `tests/red/` hariç) + CET stub ikilisi + 5 e2e kapısı, ASan/UBSan altında | Commit öncesi |
| `make test-open-chain` | K-26 + T-15 açık saldırgan zinciri — **bilerek kırmızı**, `make test` dışı | Açıklar kapanınca yeşile döner |
| `make analyze` | GCC `-fanalyzer` statik analiz | Büyük değişiklik sonrası |
| `make differential` | noise.c ↔ noise-c referansı, bayt-bayt karşılaştırma | Kripto/frame değişikliği sonrası |
| `make differential-gate` | Aynı kapı + kanıt kaydı; uyuşmazlıkta exit≠0 | CI / periyodik doğrulama |
| `make fuzz` / `make fuzz-run*` | AFL++ hedefleri | Fuzzing turu |
| `make noise-star-spike` | HACL* Noise* ikinci oracle spike (repo dışı, zorunlu değil) | Opsiyonel doğrulama |
| `make clean` | Üretilmiş `.o`, binary ve test dosyalarını siler | Build sorunlarında |
| `make V=1` | GCC komutlarını gösterir | Flag debug'ı |
| `make TUI=1` | termbox2 TUI arayüzü | TUI ile çalışma |
| `make FD_AUDIT=1` | Yalnız debug: Landlock öncesi açık fd tablosunu loglar (`/proc/self/fd`, CLOEXEC dahil); release/analyze ile reddedilir | Manuel sandbox öncesi fd denetimi |
| `make NO_SECCOMP=1` | Seccomp katmanını devre dışı bırakır | Build varyantı testi |

## Debug (`make debug`)

```
-O0 -g3 -fno-omit-frame-pointer -fno-inline -DDEBUG
-fsanitize=address,undefined -ftrivial-auto-var-init=zero
```

- Optimizasyon yok → her satır debugger'da görünür.
- **ASan + UBSan** → heap/stack overflow, UAF, undefined behavior yakalanır.
- `LOG_DEBUG` makroları aktif; binary büyük ve yavaş, **sadece geliştirme için**.

## Release (`make release`)

```
-O2 -g -flto=auto -fhardened -DNDEBUG ...
```

- GCC **14+** gerekir (`-std=c23`, `-fhardened`, `strub`).
- `-fhardened` FORTIFY_SOURCE=3 ve ilgili sertleştirme bayraklarını getirir.
- **x86 CET yalnız Linux'ta:** `CET_CFLAGS = -fcf-protection=full` ve link'te
  `CET_LDFLAGS = -Wl,-z,shstk`. `PLATFORM=android` iken ikisi de boş kalır;
  arm64 araç zincirinde bu bayraklar geçersiz olurdu.
- RELRO + NOW + noexecstack; `strip --strip-debug` (`.symtab` korunur).
- `LOG_DEBUG` derlenmeden çıkar, `NDEBUG` tanımlı.
- Release sonunda `objdump -T` ile sanitizer sembolü kalıp kalmadığı kontrol edilir.
- Ayrıca `NOISE_TEST_DETERMINISTIC` + `NDEBUG` birlikte görülürse derleme `#error`
  ile kırılır (`include/common.h`) — test hook'ları üretim binary'sine sızamaz.

## Android (`make android release`)

- `android` goal'ı `PLATFORM=android`'i otomatik seçer; `NO_SECCOMP=1` zorunlu.
- `PLATFORM_DEF = -DNOX_PLATFORM_ANDROID -DNOX_NO_X86_ASM`;
  `common.h` bundan `NOX_NO_LANDLOCK`'u türetir.
- Aynı `RELEASE_FLAGS` / `RELEASE_LINK` sertleştirmesi, **ancak CET yok**.
- Not: bu hedef bugün host x86 GCC ile derlenir; gerçek arm64/Termux portu ayrı bir iş.

## Test (`make test`)

- Her `tests/test_*.c` ayrı binary olarak derlenir; `src/main.c` hariç tüm modüller linklenir.
  Kapsam dışı: legacy `tests/test_seccomp.c` (ayrı `make seccomp-test` hedefi),
  `tests/cbmc_*.c`, `tests/fuzz_*.c`, `tests/noise_star_*.c` spike'ı ve
  `tests/red/` (bilerek kırmızı `test-open-chain`). Ek olarak
  `test_cet_shstk_no_x86_asm` stub ikilisi ve 5 e2e kapısı (onion derive,
  Tor detach, seccomp bad-patch dedektörü, NO_SECCOMP build, Landlock
  eski-header debug `#warning` / release `#error` kapısı) koşar.
- ASan/UBSan aktif; alt kapılar ayrı hedeflerle de koşulabilir
  (ör. `make test-tor-detach`, `make seccomp-test`).
- Çıktı: başarı/başarısız test listesi (sabit bir test sayısı yok; yeni testler ekleniyor).

## Analyze (`make analyze`)

- GCC `-fanalyzer` ile double-free, null deref, leak, buffer overflow derleme zamanında aranır.
- Yavaş ama değerli; `make analyze 2>&1 | tee analiz.txt` ile kaydedilebilir.

## Diferansiyel doğrulama

- Referans: noise-c commit `cfe25410979a87391bb9ac8d4d4bef64e9f268c6` (sabit),
  kurulum öneki `NOISE_C_PREFIX` (varsayılan `/usr/local`). noise-c autotools kullanır;
  kurulum adımları `.github/workflows/differential.yml` içinde.
- `make differential` → harness'i derler ve karşılaştırmayı koşar.
- `make differential-gate` → taze derleme + koşu + kanıt kaydı
  (`run.log`, `build.log`, `metadata.txt`, `summary.txt`); uyuşmazlıkta sıfırdan farklı çıkar.
- Kanıt dizini `DIFF_EVIDENCE_DIR` ile verilir (varsayılan `docs-priv/kanit/noise-differential-<tarih>`).
- CI: `.github/workflows/differential.yml` — main push, noise ile ilgili PR'lar,
  haftalık cron ve manuel tetikleme.

## Fuzzing

- `make fuzz` tüm AFL++ hedeflerini derler; `make fuzz-run*` ilgili hedefi başlatır.
- Ayrıntı ve hedef listesi: [`FUZZING.md`](FUZZING.md).
- noise-star spike: `scripts/build-noise-star.sh` ile HACL* (pin `349b052`) repo dışına
  kurulur, ardından `make noise-star-spike`. Zorunlu kapı değil, ikinci oracle denemesidir.
