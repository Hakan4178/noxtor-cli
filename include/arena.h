/* SPDX-License-Identifier: GPL-3.0-or-later
 * arena.h — Secure arena public API
 *
 * Key materyali için mmap + mlock tabanlı arena (MAP_LOCKED kaldırıldı).
 * Normal malloc kullanılmaz — mlock ile swap riski azaltılır; mlock
 * başarısızsa yalnızca NOX_ARENA_STRICT_LOCK modunda hata döner.
 * 16-byte aligned bump allocator (libsodium SIMD uyumu).
 * Guard page'ler buffer overflow'u SIGSEGV'ye çevirir.
 */

#ifndef PARANOID_ARENA_H
#define PARANOID_ARENA_H

#include "types.h"

/* Arena varsayılan boyutu — 64 KB usable (RLIMIT_MEMLOCK sınırı) */
#define NOX_ARENA_DEFAULT_SIZE  (64U * 1024U)

/*
 * arena_init — Güvenli arena oluştur
 *
 * @a:    Boş (sıfırlanmış) arena struct'ı — `= {0}`
 * @size: İstenen kullanılabilir alan (guard page'ler hariç)
 *
 * Yaptıkları:
 *   1. mmap(MAP_PRIVATE | MAP_ANONYMOUS) (MAP_LOCKED kaldırıldı)
 *   2. mlock(usable) — tek gerçek garanti (man mmap: MAP_LOCKED prefault
 *      zayıf, ENOMEM olsa da mmap başarıyla döner)
 *   3. Alt guard page: mprotect(PROT_NONE)
 *   4. Üst guard page: mprotect(PROT_NONE)
 *   5. Rastgele canary üret
 *   6. Canary'yi usable alanın sonuna yaz
 *
 * Return: NOX_OK, NOX_ERR_ALLOC veya NOX_ERR_STATE (arena zaten aktif)
 */
__attribute__((strub))
nox_err_t arena_init(struct secure_arena *a, size_t size);

/*
 * arena_alloc — Arena'dan bellek ayır (bump allocator)
 *
 * @a:    Aktif arena
 * @size: İstenen byte sayısı (16-byte'a yuvarlanır)
 *
 * Return: Hizalanmış pointer veya NULL (taşma durumunda)
 *
 * Not: free() yoktur — arena bir bütün olarak destroy edilir.
 */
__attribute__((strub))
void *arena_alloc(struct secure_arena *a, size_t size);

/*
 * arena_alloc_canary — Honeypot allocation
 *
 * Key'lerin arasına sahte key'ler yerleştirir.
 * Rastgele byte'larla doldurulur — basit signature-based memory
 * scanning'i zorlaştırır. Ancak RCE sonrası pointer/reference takibi,
 * Noise state/register/stack incelemesi gibi tekniklerle gerçek key
 * ayırt edilebileceğinden ayırt edilemezlik garantisi vermez.
 * Honeypot'lar normal arena bloklarıdır.
 *
 * Return: Rastgele byte'larla dolu pointer veya NULL
 */
__attribute__((strub))
void *arena_alloc_canary(struct secure_arena *a, size_t size);

/*
 * arena_check_canary — Canary bütünlük kontrolü
 *
 * Taşma tespiti. Canary bozulmuşsa programı sonlandırır (abort).
 * Kritik noktalarda çağrılmalı (alloc öncesi, destroy öncesi).
 */
__attribute__((strub))
void arena_check_canary(const struct secure_arena *a);

/*
 * arena_is_valid — Mapping invariant doğrulaması (test için public)
 *
 * Eski zayıf 5 koşul yerine gerçek mmap invariant'ını doğrular:
 *   total == page_size + page_align(usable_size+NOX_CANARY_LEN) + page_size
 * Saldırganın 1TB/2TB gibi tutarlı görünen sahte struct'ını yakalar.
 */
__attribute__((strub))
nox_hardbool_t arena_is_valid(const struct secure_arena *a);

/*
 * arena_destroy — Arena'yı güvenli şekilde yok et
 *
 * Yaptıkları:
 *   1. Canary kontrolü
 *   2. sodium_memzero(usable alan)
 *   3. Memory barrier
 *   4. munmap(tüm alan)
 *   5. Struct'ı sıfırla
 */
__attribute__((strub))
void arena_destroy(struct secure_arena *a);

/*
 * arena_bytes_used — Kullanılan byte sayısı
 * arena_bytes_free — Kalan byte sayısı
 */
size_t arena_bytes_used(const struct secure_arena *a);
size_t arena_bytes_free(const struct secure_arena *a);

/*
 * arena_save — Mevcut offset'i kaydet (session scope başlangıcı)
 * arena_restore — Kaydedilen offset'e geri dön
 *
 * Geri alınan alan sodium_memzero() ile sıfırlanır.
 * Session bittiğinde hs/session belleğini geri kazanır.
 */
size_t arena_save(const struct secure_arena *a);
__attribute__((strub))
void   arena_restore(struct secure_arena *a, size_t saved_offset);

#endif /* PARANOID_ARENA_H */
