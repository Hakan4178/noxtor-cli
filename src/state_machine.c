/* SPDX-License-Identifier: GPL-3.0-or-later
 * state_machine.c — Peer bağlantı durum makinesi implementasyonu
 *
 * Geçiş tablosu + dispatch motoru + action fonksiyonları.
 *
 * Tasarım kararları:
 *   - Tablo statik, const — derleme zamanında doğrulanabilir.
 *   - Linear search — tablo küçük (~30 entry), O(n) yeterli.
 *   - Action fonksiyonları NOX_OK dönerse state geçişi uygulanır.
 *   - Action'lar sm_dispatch()'i tekrar çağırabilir; kodda derinlik sınırı
 *     yoktur (mevcut yollar HS → IDLE; action_session_up bir stub'dur).
 */

#include "state_machine.h"
#include "arena.h"
#include "common.h"
#include "database.h"
#include "file_transfer.h"
#include "frame_queue.h"
#include "network.h"
#include "noise.h"
#include "stdin_handler.h"
#include "types.h"
#include "frontend.h"

#include <string.h>
#include <time.h>
#include <stdio.h>
#include <unistd.h>

/* C2: TOFU epoch token sabit boyutu — peer_session örnek token'ı ↔
 * app_state snapshot aynı genişlikte kalmalı (daraltma = sessiz kayıp). */
NOX_STATIC_ASSERT(sizeof(((struct peer_session *)0)->tofu_epoch) ==
                  sizeof(((struct app_state *)0)->tofu_prompt_epoch),
                  "C2: tofu_epoch ↔ tofu_prompt_epoch boyut eşitliği");

/* ================================================================
 * DEBUG YARDIMCILARI — state/event → string
 * ================================================================ */

static const char *const state_names[] = {
    [ST_IDLE]           = "IDLE",
    [ST_CONNECTING]     = "CONNECTING",
    [ST_HANDSHAKE_INIT] = "HANDSHAKE_INIT",
    [ST_HANDSHAKE_RESP] = "HANDSHAKE_RESP",
    [ST_TOFU_PENDING]   = "TOFU_PENDING",
    [ST_ACTIVE]         = "ACTIVE",
    [ST_FILE_TX]        = "FILE_TX",
    [ST_FILE_RX]        = "FILE_RX",
};

static const char *const event_names[] = {
    [EV_CONNECT_CMD]       = "CONNECT_CMD",
    [EV_PEER_ACCEPTED]     = "PEER_ACCEPTED",
    [EV_HANDSHAKE_MSG]     = "HANDSHAKE_MSG",
    [EV_HANDSHAKE_DONE]    = "HANDSHAKE_DONE",
    [EV_SESSION_READY]     = "SESSION_READY",
    [EV_TOFU_ACCEPTED]     = "TOFU_ACCEPTED",
    [EV_TOFU_REJECTED]     = "TOFU_REJECTED",
    [EV_PEER_DISCONNECTED] = "PEER_DISCONNECTED",
    [EV_HANDSHAKE_TIMEOUT] = "HANDSHAKE_TIMEOUT",
    [EV_HANDSHAKE_ERROR]   = "HANDSHAKE_ERROR",
    [EV_FILE_START]        = "FILE_START",
    [EV_FILE_RX_START]     = "FILE_RX_START",
    [EV_FILE_DONE]         = "FILE_DONE",
    [EV_RATE_LIMIT]        = "RATE_LIMIT",
    [EV_SEQ_MISMATCH]      = "SEQ_MISMATCH",
    [EV_ARENA_FAIL]        = "ARENA_FAIL",
    [EV_TOR_DIED]          = "TOR_DIED",
    [EV_CRYPTO_FAIL]       = "CRYPTO_FAIL",
};

const char *sm_state_name(peer_state_t st)
{
    if ((unsigned)st < ST_COUNT)
        return state_names[st];
    return "UNKNOWN";
}

const char *sm_event_name(peer_event_t ev)
{
    if ((unsigned)ev < EV_COUNT)
        return event_names[ev];
    return "UNKNOWN";
}

/* ================================================================
 * ACTION FONKSİYONLARI
 * ================================================================ */

/* İleri bildirimler */
typedef nox_err_t (*transition_fn)(struct peer_session *, struct app_state *,
                                   peer_event_t);

static nox_err_t action_cleanup(struct peer_session *ps, struct app_state *state,
                                peer_event_t ev);
static nox_err_t action_connect(struct peer_session *ps, struct app_state *state,
                                peer_event_t ev);
static nox_err_t action_accept(struct peer_session *ps, struct app_state *state,
                               peer_event_t ev);
static nox_err_t action_hs_process(struct peer_session *ps, struct app_state *state,
                                   peer_event_t ev);
static nox_err_t action_tofu_prompt(struct peer_session *ps, struct app_state *state,
                                    peer_event_t ev);
static nox_err_t action_tofu_accept(struct peer_session *ps, struct app_state *state,
                                    peer_event_t ev);
static nox_err_t action_session_up(struct peer_session *ps, struct app_state *state,
                                   peer_event_t ev);
static nox_err_t action_file_begin(struct peer_session *ps, struct app_state *state,
                                   peer_event_t ev);
static nox_err_t action_file_end(struct peer_session *ps, struct app_state *state,
                                peer_event_t ev);
static nox_err_t action_file_begin_rx(struct peer_session *ps, struct app_state *state,
                                       peer_event_t ev);

/* ================================================================
 * GEÇİŞ TABLOSU
 *
 * {mevcut_state, olay, hedef_state, action_fonksiyonu}
 *
 * Linear search ile eşleşme aranır.
 * İlk eşleşme kullanılır — sıralama önemli.
 * ================================================================ */

typedef struct {
    peer_state_t  from;
    peer_event_t  event;
    peer_state_t  to;
    transition_fn action;
} state_transition_t;

static const state_transition_t transitions[] = {
/*  FROM               EVENT                  TO                 ACTION              */

/* ── IDLE → Bağlantı Başlangıcı ────────────────────────────────── */
  { ST_IDLE,           EV_CONNECT_CMD,        ST_HANDSHAKE_INIT, action_connect      },
  { ST_IDLE,           EV_PEER_ACCEPTED,      ST_HANDSHAKE_RESP, action_accept       },

/* ── HANDSHAKE → Mesaj İşleme (state değişmez, msg_index artar) ── */
  { ST_HANDSHAKE_INIT, EV_HANDSHAKE_MSG,      ST_HANDSHAKE_INIT, action_hs_process   },
  { ST_HANDSHAKE_RESP, EV_HANDSHAKE_MSG,      ST_HANDSHAKE_RESP, action_hs_process   },

/* ── HANDSHAKE → Tamamlanma ─────────────────────────────────────── */
  { ST_HANDSHAKE_INIT, EV_SESSION_READY,      ST_ACTIVE,         action_session_up   },
  { ST_HANDSHAKE_RESP, EV_SESSION_READY,      ST_ACTIVE,         action_session_up   },
  { ST_HANDSHAKE_INIT, EV_HANDSHAKE_DONE,     ST_TOFU_PENDING,   action_tofu_prompt  },
  { ST_HANDSHAKE_RESP, EV_HANDSHAKE_DONE,     ST_TOFU_PENDING,   action_tofu_prompt  },

/* ── TOFU → Karar ──────────────────────────────────────────────── */
  { ST_TOFU_PENDING,   EV_TOFU_ACCEPTED,      ST_ACTIVE,         action_tofu_accept  },
  { ST_TOFU_PENDING,   EV_TOFU_REJECTED,      ST_IDLE,           action_cleanup      },

/* ── ACTIVE → Dosya Transfer ───────────────────────────────────── */
  { ST_ACTIVE,         EV_FILE_START,          ST_FILE_TX,        action_file_begin   },
  { ST_ACTIVE,         EV_FILE_RX_START,       ST_FILE_RX,        action_file_begin_rx },
  { ST_FILE_TX,        EV_FILE_DONE,           ST_ACTIVE,         action_file_end     },
  { ST_FILE_RX,        EV_FILE_DONE,           ST_ACTIVE,         action_file_end     },

/* ── ST_CONNECTING..ST_FILE_RX için Disconnect (ST_IDLE yok) ────── */
  { ST_CONNECTING,     EV_PEER_DISCONNECTED,   ST_IDLE,           action_cleanup      },
  { ST_HANDSHAKE_INIT, EV_PEER_DISCONNECTED,   ST_IDLE,           action_cleanup      },
  { ST_HANDSHAKE_RESP, EV_PEER_DISCONNECTED,   ST_IDLE,           action_cleanup      },
  { ST_TOFU_PENDING,   EV_PEER_DISCONNECTED,   ST_IDLE,           action_cleanup      },
  { ST_ACTIVE,         EV_PEER_DISCONNECTED,   ST_IDLE,           action_cleanup      },
  { ST_FILE_TX,        EV_PEER_DISCONNECTED,   ST_IDLE,           action_cleanup      },
  { ST_FILE_RX,        EV_PEER_DISCONNECTED,   ST_IDLE,           action_cleanup      },

/* ── Handshake Timeout ─────────────────────────────────────────── */
  { ST_HANDSHAKE_INIT, EV_HANDSHAKE_TIMEOUT,   ST_IDLE,           action_cleanup      },
  { ST_HANDSHAKE_RESP, EV_HANDSHAKE_TIMEOUT,   ST_IDLE,           action_cleanup      },

/* ── Handshake Error ───────────────────────────────────────────── */
  { ST_HANDSHAKE_INIT, EV_HANDSHAKE_ERROR,     ST_IDLE,           action_cleanup      },
  { ST_HANDSHAKE_RESP, EV_HANDSHAKE_ERROR,     ST_IDLE,           action_cleanup      },

/* ── Sequence Mismatch ─────────────────────────────────────────── */
  { ST_ACTIVE,         EV_SEQ_MISMATCH,        ST_IDLE,           action_cleanup      },
  { ST_FILE_TX,        EV_SEQ_MISMATCH,        ST_IDLE,           action_cleanup      },
  { ST_FILE_RX,        EV_SEQ_MISMATCH,        ST_IDLE,           action_cleanup      },

/* ── Arena Fail ────────────────────────────────────────────────── */
  { ST_HANDSHAKE_INIT, EV_ARENA_FAIL,          ST_IDLE,           action_cleanup      },
  { ST_HANDSHAKE_RESP, EV_ARENA_FAIL,          ST_IDLE,           action_cleanup      },

/* ── Tor Died — Her durumdan idle'e ──────────────────────────────── */
  { ST_IDLE,             EV_TOR_DIED,           ST_IDLE,           action_cleanup      },
  { ST_CONNECTING,       EV_TOR_DIED,           ST_IDLE,           action_cleanup      },
  { ST_HANDSHAKE_INIT,   EV_TOR_DIED,           ST_IDLE,           action_cleanup      },
  { ST_HANDSHAKE_RESP,   EV_TOR_DIED,           ST_IDLE,           action_cleanup      },
  { ST_TOFU_PENDING,     EV_TOR_DIED,           ST_IDLE,           action_cleanup      },
  { ST_ACTIVE,           EV_TOR_DIED,           ST_IDLE,           action_cleanup      },
  { ST_FILE_TX,          EV_TOR_DIED,           ST_IDLE,           action_cleanup      },
  { ST_FILE_RX,          EV_TOR_DIED,           ST_IDLE,           action_cleanup      },

/* ── Crypto/Protocol Fail — Her durumdan idle'e ─────────────────── */
  { ST_IDLE,             EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      },
  { ST_CONNECTING,       EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      },
  { ST_HANDSHAKE_INIT,   EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      },
  { ST_HANDSHAKE_RESP,   EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      },
  { ST_TOFU_PENDING,     EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      },
  { ST_ACTIVE,           EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      },
  { ST_FILE_TX,          EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      },
  { ST_FILE_RX,          EV_CRYPTO_FAIL,        ST_IDLE,           action_cleanup      },

/* ── Rate Limit ────────────────────────────────────────────────── */
  { ST_HANDSHAKE_INIT, EV_RATE_LIMIT,          ST_IDLE,           action_cleanup      },
  { ST_HANDSHAKE_RESP, EV_RATE_LIMIT,          ST_IDLE,           action_cleanup      },
};

#define TRANSITION_COUNT (sizeof(transitions) / sizeof(transitions[0]))

/* ================================================================
 * DISPATCH MOTORU
 * ================================================================ */

// Real attack surface in practice: untrusted state/event (peer-controlled)
nox_err_t sm_dispatch(struct peer_session *ps, struct app_state *state,
                      peer_event_t event)
{
    for (size_t i = 0; i < TRANSITION_COUNT; i++) {
        const state_transition_t *t = &transitions[i];

        if (t->from != ps->state || t->event != event)
            continue;

        NOX_INFO(LOG_MOD_MAIN, "SM: %s + %s → %s",
                 sm_state_name(t->from),
                 sm_event_name(event),
                 sm_state_name(t->to));

        nox_err_t err = t->action(ps, state, event);
        if (err == NOX_OK) {
            ps->state = t->to;
        }
        return err;
    }

    /* Geçersiz geçiş — bu state'te bu event beklenmiyordu */
    NOX_WARN(LOG_MOD_MAIN, "SM: geçersiz geçiş %s + %s — yok sayılıyor",
             sm_state_name(ps->state), sm_event_name(event));
    return NOX_ERR_STATE;
}

nox_err_t sm_dispatch_active(struct app_state *state, peer_event_t event)
{
    struct peer_session *ps = ACTIVE_PEER(state);
    if (!ps)
        return NOX_ERR_NOT_FOUND;
    return sm_dispatch(ps, state, event);
}

void sm_set_active_peer(struct app_state *state, struct peer_session *ps)
{
    if (!state || !ps)
        return;
    if (ps < state->peers || ps >= state->peers + NOX_MAX_PEERS)
        return;

    state->active_peer_idx = (int)(ps - state->peers);
    strncpy(state->active_peer_onion, ps->peer_onion, NOX_ONION_LEN);
    state->active_peer_onion[NOX_ONION_LEN] = '\0';
}

/* ================================================================
 * ACTION: CLEANUP — Merkezi temizlik
 *
 * Tüm peer state'ini sıfırlar. Herhangi bir hata / disconnect /
 * timeout / reject durumunda çağrılır.
 *
 * Bu fonksiyon, refactör öncesinde 18 farklı yerde tekrarlanan
 * cleanup kodunun tek noktasıdır.
 * ================================================================ */
static nox_err_t action_cleanup(struct peer_session *ps, struct app_state *state,
                                peer_event_t ev)
{
    (void)ev;

    /* 1. Soket temizliği */
    if (ps->fd >= 0) {
        epoll_remove_fd(state->epoll_fd, ps->fd);
        close(ps->fd);
        ps->fd = -1;
    }

    /* 2. Kriptografik state — key material'ı sıfırla ve serbest bırak */
    if (ps->hs) {
        sodium_memzero(ps->hs, sizeof(struct noise_handshake));
        sodium_free(ps->hs);
    }
    if (ps->session) {
        sodium_memzero(ps->session, sizeof(struct noise_session));
        sodium_free(ps->session);
    }
    ps->hs      = NULL;
    ps->session  = NULL;
    ps->tx_seq   = 0;
    ps->rx_seq   = 0;

    /* 3. Peer identity — Güvenli bir şekilde sıfırla */
    sodium_memzero(ps->peer_onion, sizeof(ps->peer_onion));
    sodium_memzero(ps->connect_target, sizeof(ps->connect_target));

    /* 4. TOFU state — Hassas verileri sıfırla.
     * C2: cleanup, aktif prompt'un sahibi olan peer'ı kaldırıyorsa global
     * onay token'ını da kapat. Epoch global monoton olduğundan eşleşme
     * başka bir peer'ın prompt'unu yanlışlıkla kapatmaz. */
    if (state->tofu_prompt_epoch != 0 &&
        ps->tofu_epoch == state->tofu_prompt_epoch) {
        state->tofu_prompt_epoch = 0;
        sodium_memzero(state->tofu_prompt_fp, sizeof(state->tofu_prompt_fp));
    }
    ps->tofu_pending = false;
    ps->tofu_peer_fd = -1;
    ps->tofu_was_zero_key = false;
    ps->peer_verified = false;
    sodium_memzero(&ps->last_active, sizeof(ps->last_active));
    sodium_memzero(&ps->frame_start, sizeof(ps->frame_start));
    sodium_memzero(ps->tofu_onion, sizeof(ps->tofu_onion));
    sodium_memzero(ps->tofu_name, sizeof(ps->tofu_name));
    sodium_memzero(ps->tofu_new_key, sizeof(ps->tofu_new_key));

    /* 5. Dosya transferleri — peer'a özel state */
    ps->queue_flushed = false;
    ps->db_retry_pending = false;
    frame_queue_reset(ps);
    if (ps->rx_file.active) {
        if (ps->rx_file.fd >= 0)
            close(ps->rx_file.fd);
        if (state->downloads_dir_fd >= 0 && ps->rx_file.local_name[0] != '\0')
            unlinkat(state->downloads_dir_fd, ps->rx_file.local_name, 0);
        sodium_memzero(&ps->rx_file, sizeof(ps->rx_file));
        ps->rx_file.fd = -1;
    }
    if (ps->tx_file.active) {
        if (ps->tx_file.fd >= 0)
            close(ps->tx_file.fd);
        if (ps->tx_file.plain_buf)
            sodium_free(ps->tx_file.plain_buf);
        sodium_memzero(&ps->tx_file, sizeof(ps->tx_file));
        ps->tx_file.fd = -1;
    }

    /* 6. Recv buffer sıfırlama */
    sodium_memzero(ps->recv_buf, sizeof(ps->recv_buf));
    ps->recv_pos = 0;

    /* 6b. H2/H3: RX plaintext çalışma tamponu — tek sahibi peer,
     * tek serbest noktası burası. Bir sonraki oturuma plaintext sızmaz. */
    if (ps->rx_pt_buf) {
        sodium_memzero(ps->rx_pt_buf, NOX_MAX_MSG_LEN + 1);
        sodium_free(ps->rx_pt_buf);
        ps->rx_pt_buf = NULL;
    }

    /* 7. Peer identity — name ve unread_count */
    sodium_memzero(ps->name, sizeof(ps->name));
    ps->unread_count = 0;

    /* 8. Aktif peer index — eğer bu peer aktifse sıfırla */
    if (state->active_peer_idx >= 0 &&
        (unsigned)state->active_peer_idx < NOX_MAX_PEERS &&
        &state->peers[state->active_peer_idx] == ps) {
        state->active_peer_idx = -1;
        sodium_memzero(state->active_peer_onion, sizeof(state->active_peer_onion));
    }

    return NOX_OK;
}

/* ================================================================
 * ACTION STUBLARI — Adım 3-5'te doldurulacak
 *
 * Şimdilik NOX_OK döndürüyorlar — state geçişini onaylıyorlar.
 * Gerçek implementasyon event loop kodundan taşınacak.
 * ================================================================ */

static nox_err_t action_connect(struct peer_session *ps, struct app_state *state,
                                peer_event_t ev)
{
    (void)ps; (void)state; (void)ev;
    /* Adım 3'te stdin_handler.c /connect kodundan taşınacak */
    return NOX_OK;
}

static nox_err_t action_accept(struct peer_session *ps, struct app_state *state,
                               peer_event_t ev)
{
    (void)ps; (void)state; (void)ev;
    /* Adım 3'te main.c accept4 kodundan taşınacak */
    return NOX_OK;
}

static nox_err_t action_hs_process(struct peer_session *ps, struct app_state *state,
                                   peer_event_t ev)
{
    (void)ps; (void)state; (void)ev;
    /* Adım 3'te main.c handshake_read/write kodundan taşınacak */
    return NOX_OK;
}

static nox_err_t action_tofu_prompt(struct peer_session *ps, struct app_state *state,
                                    peer_event_t ev)
{
    (void)ev;
    /* C2 FIX: Her TOFU örneğine monotonic epoch. Prompt UI event_loop.c'de
     * basılır (ps->tofu_new_key o an ekrandaki fp'dir); snapshot yalnız
     * cevaplanmamış bir prompt yokken yazılır: slot recycle'ında (drop →
     * aynı slot → yeni prompt) EZİLMEZ, "y" uyuşmazlıkta reddedilir.
     * INVARIANT: snapshot, kullanıcı y/n ile çözmeden başka prompt
     * tarafından üzerine yazılmaz. */
    ps->tofu_epoch = ++state->tofu_epoch;
    if (state->tofu_prompt_epoch == 0) {
        state->tofu_prompt_epoch = ps->tofu_epoch;
        memcpy(state->tofu_prompt_fp, ps->tofu_new_key, NOX_KEY_LEN);
    }
    return NOX_OK;
}

static nox_err_t action_tofu_accept(struct peer_session *ps, struct app_state *state,
                                    peer_event_t ev)
{
    (void)ev;

    /* C2 FIX (defense-in-depth): onay token doğrulaması — y/n yolundaki
     * kontrolün (stdin_handler) tekrarı; oradan kaçan yol burada
     * fail-closed: slot recycle'ı (drop → yeni anahtar → aynı slot)
     * durumunda epoch/fp uyuşmaz. */
    if (ps->tofu_epoch != state->tofu_prompt_epoch ||
        sodium_memcmp(ps->tofu_new_key, state->tofu_prompt_fp, NOX_KEY_LEN) != 0) {
        ui_print_error(state,
            "TOFU onay token'ı tutarsız — bağlantı reddedildi "
            "(slot yenilenmiş olabilir; fp tekrar kontrol edin)");
        return NOX_ERR_PROTO;
    }

    /* hs geçerlilik kontrolü — peer TOFU bekleme sırasında ayrılmış olabilir */
    if (!ps->hs) {
        ui_print_error(state,
            "Handshake durumu geçersiz (peer ayrılmış olabilir)");
        return NOX_ERR_PROTO;
    }

    /* K-33: peer kontrollü isim rehbere/UI'ya girmeden önce CR/LF,
     * C1 ve bidi kontrol karakterlerinden arındırılır. Aksi halde
     * "Mallory\r\n[✓] ..." gibi adlar sahte sistem satırı üretir. */
    ui_strip_ansi(ps->tofu_name);

    /* db_add_contact — rehbere kaydet */
    if (!state->ghost_mode) {
        nox_err_t db_err = db_add_contact(
            ps->tofu_onion, ps->tofu_name, ps->tofu_new_key);
        if (db_err != NOX_OK) {
            ui_print_error(state, "Rehbere kaydetme başarısız");
            /* devam et — session yine kurulabilir */
        }
    } else {
        NOX_INFO(LOG_MOD_MAIN, "ghost mod aktif — rehber kaydı atlandı");
    }

    /* Session oluştur */
    ps->session = sodium_malloc(sizeof(struct noise_session));
    if (!ps->session) {
        ui_print_error(state, "Arena bellek hatası");
        sm_dispatch(ps, state, EV_PEER_DISCONNECTED);
        return NOX_ERR_ALLOC;
    }
    /* sodium_malloc 0xdb doldurur; hardbool(0)'da 0xdb trap,
     * fallback bool'da true olur. Deterministik zero-init
     * (handshake_split de sıfırlar). */
    sodium_memzero(ps->session, sizeof(*ps->session));

    if (handshake_split(ps->hs, ps->session) != NOX_OK) {
        ui_print_error(state, "session split başarısız");
        sodium_free(ps->session);
        ps->session = NULL;
        sm_dispatch(ps, state, EV_PEER_DISCONNECTED);
        return NOX_ERR_PROTO;
    }

    sodium_free(ps->hs);
    ps->hs = NULL; /* handshake tüketildi — timeout tetiklemesin */
    ps->tx_seq = 0;
    ps->rx_seq = 0;
    ps->queue_flushed = false;
    frame_queue_reset(ps);
    ps->db_retry_pending = false;
    /* H-1 FIX: TOFU ile kurulan oturum doğrulanmamış sayılır — kuyruk
     * sızıntısını önlemek için peer_verified=false bırakılır. Doğrulama
     * başarılı olduğunda event_loop.c, SESSION_READY dispatch'inden önce
     * peer_verified=true yapar (action_session_up stub'u bunu yapmaz). */
    ps->peer_verified = false;
    clock_gettime(CLOCK_MONOTONIC, &ps->last_active);
    /* B1: TOFU onayı beklerken gelen baytlar yeni bir frame'in parçası
     * olabilir. Onay gecikmesi trickle sayılmamalı; ACTIVE'e geçerken
     * yarım frame saatini sıfırla. */
    if (ps->recv_pos > 0)
        clock_gettime(CLOCK_MONOTONIC, &ps->frame_start);
    NOX_DEBUG(LOG_MOD_NOISE,
              "session setup (TOFU): tx_seq=0 rx_seq=0 queue_flushed=false verified=0 tofu_zero=%d",
              ps->tofu_was_zero_key);
    ps->tofu_pending = false;

    /* Peer kimliğini ata */
    snprintf(ps->peer_onion, sizeof(ps->peer_onion), "%s", ps->tofu_onion);
    strncpy(ps->name, ps->tofu_name, NOX_CONTACT_NAME_LEN);
    ps->name[NOX_CONTACT_NAME_LEN] = '\0';
    /* K-23: indeks + gösterim aynı peer'ı işaret etmeli. */
    sm_set_active_peer(state, ps);

    NOX_INFO(LOG_MOD_NOISE, "session kuruldu — mesajlaşma hazır");
    ui_print_system(state, "[✓] şifreli kanal kuruldu (%s)", ps->tofu_name);
    ui_reset_sender();

    return NOX_OK;
}

static nox_err_t action_session_up(struct peer_session *ps, struct app_state *state,
                                   peer_event_t ev)
{
    (void)ps; (void)state; (void)ev;
    /* Adım 4'te main.c bilinen peer session kodundan taşınacak */
    return NOX_OK;
}

static nox_err_t action_file_begin(struct peer_session *ps, struct app_state *state,
                                   peer_event_t ev)
{
    (void)ps; (void)state; (void)ev;
    /* Adım 5'te dosya transfer state geçişi */
    return NOX_OK;
}

static nox_err_t action_file_end(struct peer_session *ps, struct app_state *state,
                                peer_event_t ev)
{
    (void)ps; (void)state; (void)ev;
    /* Adım 5'te dosya transfer tamamlanma */
    return NOX_OK;
}

static nox_err_t action_file_begin_rx(struct peer_session *ps, struct app_state *state,
                                       peer_event_t ev)
{
    (void)ps; (void)state; (void)ev;
    /* Adım 5'te dosya alım state geçişi */
    return NOX_OK;
}
