/* SPDX-License-Identifier: GPL-3.0-or-later
 * noise.h — Noise XX handshake + transport public API
 *
 * Pattern: Noise_XX_25519_ChaChaPoly_BLAKE2b
 *
 * XX handshake 3 mesaj:
 *   → e                           (initiator → responder)
 *   ← e, ee, s, es                (responder → initiator)
 *   → s, se                       (initiator → responder)
 *
 * Handshake bitince iki CipherState döner (tx/rx).
 * Transport: ChaCha20-Poly1305 AEAD, 64-bit nonce counter.
 */

#ifndef PARANOID_NOISE_H
#define PARANOID_NOISE_H

#include "types.h"

/* ================================================================
 * NOISE SABİTLERİ
 * ================================================================ */

/* Protokol adı — 64 baytdan kısa olduğu için Initialize'da zero-pad edilir
 * (HASH() uygulanmaz; Noise spec'in kısa-ad kuralı). src/noise.c:symmetric_init. */
#define NOISE_PROTOCOL_NAME \
    "Noise_XX_25519_ChaChaPoly_BLAKE2b"

/* Handshake mesaj limitleri */
#define NOISE_MAX_HANDSHAKE_LEN   256U

/* Transport payload limiti (MAC dahil) */
#define NOISE_MAX_PAYLOAD_LEN     (NOX_MAX_MSG_LEN + NOX_MAC_LEN)

/* ================================================================
 * CIPHER STATE API — Transport encryption
 * ================================================================ */

/*
 * cipher_init — CipherState sıfırla
 * cipher_init_key — Key ile başlat (handshake sonunda çağrılır)
 */
__attribute__((strub))
void cipher_init(struct noise_cipher_state *cs);
__attribute__((strub))
void cipher_init_key(struct noise_cipher_state *cs,
                     const uint8_t key[NOX_KEY_LEN]);

/*
 * cipher_encrypt — AEAD şifreleme
 *
 * @cs:      CipherState (key + nonce counter)
 * @ad:      Associated data (hash)
 * @ad_len:  AD uzunluğu
 * @plaintext:  Şifrelenecek veri
 * @pt_len:  Plaintext uzunluğu
 * @out:     Çıktı buffer (pt_len + 16 byte MAC)
 *
 * Nonce: keyed şifreleme AEAD öncesi bir nonce rezerve eder; AEAD
 * rezervasyon sonrası başarısız olsa bile nonce tüketilmiş kalır,
 * geri alınmaz.
 *
 * Return: Keyed: şifreli veri uzunluğu (pt_len + MAC); keyless
 *         handshake pass-through: pt_len; hata: -1.
 */
__attribute__((strub))
ssize_t cipher_encrypt(struct noise_cipher_state *cs,
                       const uint8_t *ad, size_t ad_len,
                       const uint8_t *plaintext, size_t pt_len,
                       uint8_t *out);

/*
 * cipher_decrypt — AEAD çözme
 *
 * Return: Plaintext uzunluğu veya -1 (geçersiz boyut/nonce tükendi/MAC)
 */
__attribute__((strub))
ssize_t cipher_decrypt(struct noise_cipher_state *cs,
                       const uint8_t *ad, size_t ad_len,
                       const uint8_t *ciphertext, size_t ct_len,
                       uint8_t *out);

/* ================================================================
 * SYMMETRIC STATE API — Handshake sırasında
 * ================================================================ */

/*
 * symmetric_init — SymmetricState başlat
 *
 * Protokol adı 64 bayttan kısaysa zero-pad ile, değilse BLAKE2b ile h'ye
 * yazılır; ck h'nin kopyasıdır.
 */
__attribute__((strub))
void symmetric_init(struct noise_symmetric_state *ss,
                    const char *protocol_name);

/* MixKey — DH çıktısını chaining key'e karıştır */
__attribute__((strub)) nox_err_t symmetric_mix_key(struct noise_symmetric_state *ss,
                            const uint8_t *input_key_material, size_t len);

/* MixHash — Veriyi handshake hash'e karıştır */
__attribute__((strub)) void symmetric_mix_hash(struct noise_symmetric_state *ss,
                        const uint8_t *data, size_t len);

/* EncryptAndHash — Veriyi şifrele + hash'e karıştır */
__attribute__((strub)) ssize_t symmetric_encrypt_and_hash(struct noise_symmetric_state *ss,
                                   const uint8_t *plaintext, size_t pt_len,
                                   uint8_t *out);

/* DecryptAndHash — Çöz + hash'e karıştır; başarısızlıkta h sıfırlanır
 * ve transcript bir daha kullanılamaz (fail-closed). */
__attribute__((strub))
ssize_t symmetric_decrypt_and_hash(struct noise_symmetric_state *ss,
                                   const uint8_t *ciphertext, size_t ct_len,
                                   uint8_t *out, size_t out_cap);

/* Split — Handshake bitince iki CipherState döndür */
__attribute__((strub)) nox_err_t symmetric_split(struct noise_symmetric_state *ss,
                          struct noise_cipher_state *c1,
                          struct noise_cipher_state *c2);

/* ================================================================
 * HANDSHAKE API — XX pattern
 *
 * ASSUMPTION: libsodium X25519 rejects invalid points (see noise_dh() in src/noise.c).
 * INVARIANT: noise_dh never returns NOX_OK with all-zero shared secret.
 * VERIFICATION: unit/differential fuzz (noise-c), ref impl, formal (cbmc) where feasible.
 * ================================================================ */

/*
 * handshake_init — HandshakeState başlat
 *
 * @hs:         Boş HandshakeState (sodium_malloc ile allocate edilmeli —
 *              private key material swap/coredump koruması için)
 * @initiator:  true = bağlantı kuran taraf
 * @s_priv:     Static private key (32 byte, Curve25519)
 * @s_pub:      Static public key (32 byte)
 */
__attribute__((strub))
nox_err_t handshake_init(struct noise_handshake *hs,
                         bool initiator,
                         const uint8_t s_priv[NOX_KEY_LEN],
                         const uint8_t s_pub[NOX_KEY_LEN]);

/*
 * handshake_write — Sonraki handshake mesajını yaz
 *
 * @hs:      Aktif HandshakeState
 * @payload: İsteğe bağlı payload (NULL olabilir)
 * @pl_len:  Payload uzunluğu
 * @out:     Çıktı buffer
 * @out_len: Çıktı buffer boyutu (in), yazılan byte sayısı (out)
 *
 * Return: NOX_OK; NOX_ERR_STATE (yanlış sıra/failed/split);
 *         NOX_ERR_PROTO (geçersiz argüman/kapasite); NOX_ERR_CRYPTO/ALLOC.
 */
__attribute__((strub))
nox_err_t handshake_write(struct noise_handshake *hs,
                          const uint8_t *payload, size_t pl_len,
                          uint8_t *out, size_t *out_len);

/*
 * handshake_read — Gelen handshake mesajını oku
 *
 * @hs:      Aktif HandshakeState
 * @msg:     Gelen mesaj
 * @msg_len: Mesaj uzunluğu
 * @payload_out: Çözülen payload çıktısı
 * @out_cap: Payload output buffer kapasitesi (in)
 * @pl_len:  Çözülen byte sayısı (out)
 *
 * Return: NOX_OK; NOX_ERR_STATE (yanlış sıra/failed/split);
 *         NOX_ERR_PROTO (geçersiz argüman/uzunluk); NOX_ERR_AUTH;
 *         NOX_ERR_CRYPTO/ALLOC.
 */
__attribute__((strub))
nox_err_t handshake_read(struct noise_handshake *hs,
                         const uint8_t *msg, size_t msg_len,
                         uint8_t *payload_out, size_t out_cap,
                         size_t *pl_len);

/*
 * handshake_is_complete — Handshake tamamlandı mı? (hardened)
 */
nox_hardbool_t handshake_is_complete(const struct noise_handshake *hs);

/*
 * handshake_split — Handshake bitince transport session oluştur
 *
 * @hs:      Tamamlanmış HandshakeState
 * @session: Çıktı — tx/rx CipherState + remote public key
 *
 * Başarılı split sonrası handshake anahtarları silinir ve split_done
 * işaretlenir; aynı handshake ikinci kez split edilemez.
 */

__attribute__((strub))
nox_err_t handshake_split(struct noise_handshake *hs,
                          struct noise_session *session);

/* ================================================================
 * TRANSPORT API — Handshake sonrası mesajlaşma
 * ================================================================ */

/*
 * noise_encrypt — Transport mesajı şifrele
 *
 * @session:   Aktif session
 * @ad:        İlişkili veri — frame header'ın 13 byte ham wire kopyası
 * @ad_len:    AD uzunluğu; çağıran 13 baytlık ham frame header'ı sağlar.
 *             API yalnızca boş AD'yi reddeder, uzunluğu zorlamaz.
 * @plaintext: Şifrelenecek mesaj
 * @pt_len:    Plaintext uzunluğu
 * @out:       Çıktı buffer (pt_len + 16 byte MAC)
 *
 * H2: AD ZORUNLU. Header AEAD kapsamı dışında kalırsa saldırgan
 * seq/type/len alanlarını değiştirebilir; NULL/0 → -1 (fail-closed).
 *
 * Return: Şifreli veri uzunluğu veya -1
 */
__attribute__((strub))
ssize_t noise_encrypt(struct noise_session *session,
                      const uint8_t *ad, size_t ad_len,
                      const uint8_t *plaintext, size_t pt_len,
                      uint8_t *out);

/*
 * noise_decrypt — Transport mesajını çöz
 *
 * @ad/@ad_len: Şifrelemedeki header kopyasının AYNISI (H2).
 * Return: Plaintext uzunluğu veya -1 (AD veya MAC uyuşmazlığı).
 */
__attribute__((strub))
ssize_t noise_decrypt(struct noise_session *session,
                      const uint8_t *ad, size_t ad_len,
                      const uint8_t *ciphertext, size_t ct_len,
                      uint8_t *out);

/* ================================================================
 * TEST-ONLY API — Deterministik handshake (Cacophony vektörleri)
 *
 * Production build'de derlenmez.
 * Yalnızca make test sırasında -DNOISE_TEST_DETERMINISTIC aktif.
 * ================================================================ */
#ifdef NOISE_TEST_DETERMINISTIC

/*
 * handshake_inject_ephemeral — Ephemeral key'i dışarıdan enjekte et
 *
 * Test vektörleriyle deterministik handshake için gerekli.
 * Production'da ephemeral key her zaman rastgele üretilir.
 */
nox_err_t handshake_inject_ephemeral(struct noise_handshake *hs,
                                      const uint8_t e_priv[NOX_KEY_LEN]);

/*
 * handshake_init_with_prologue — Prologue destekli handshake init
 *
 * Cacophony test vektörleri non-empty prologue kullanır ("John Galt").
 * Production'da handshake_init() sabit prologue kullanır
 * ("Live Libre or Die", src/noise.c); bu API yalnızca test vektörleri içindir.
 */
nox_err_t handshake_init_with_prologue(struct noise_handshake *hs,
                                        bool initiator,
                                        const uint8_t s_priv[NOX_KEY_LEN],
                                        const uint8_t s_pub[NOX_KEY_LEN],
                                        const uint8_t *prologue,
                                        size_t prologue_len);

/*
 * handshake_get_h — Handshake hash'i oku (test-only)
 * COMPLETE sonrası, SPLIT öncesi geçerli; SPLIT sonrası ss.h
 * symmetric_split() ile sıfırlanır (postcondition: h destroyed).
 */
void handshake_get_h(const struct noise_handshake *hs, uint8_t out[64]);

/*
 * handshake_get_ck — Chaining key'i oku (test-only)
 * COMPLETE sonrası, SPLIT öncesi geçerli; SPLIT sonrası ss.ck
 * symmetric_split() ile sıfırlanır.
 */
void handshake_get_ck(const struct noise_handshake *hs, uint8_t out[64]);

/*
 * handshake_get_k — Cipher key'i oku (test-only)
 * CipherState henüz key yoksa all-zero döner.
 */
void handshake_get_k(const struct noise_handshake *hs, uint8_t out[32]);

#endif /* NOISE_TEST_DETERMINISTIC */

#endif /* PARANOID_NOISE_H */
