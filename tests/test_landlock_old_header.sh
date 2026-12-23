#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# test_landlock_old_header.sh — eski linux/landlock.h matrisi regresyonu
#
# Amaç: farklı kernel UAPI header sürümleriyle landlock_sandbox.c'nin
# derlenebilirliğini ve ağ kapısını doğrulamak:
#   h513  : Linux 5.13 (ABI 1) — REFER/TRUNCATE/net yok
#   h601  : Linux 6.1  (ABI 2) — REFER var, TRUNCATE/net yok
#   h62   : Linux 6.2–6.6 — REFER+TRUNCATE var, net yok (pre-6.7 kapısı)
#   h67   : Linux 6.7  (ABI 4) — TCP net var; IOCTL_DEV/scoped yok
#   h611  : Linux 6.10/6.11 — IOCTL_DEV var; scoped/scope makrosu yok
#
# Pre-6.7 (h513/h601/h62): debug (-DDEBUG) #warning ile geçer,
#   release (-DNDEBUG) beklenen #error ile durur, Android/NOX_NO_LANDLOCK muaf.
# h67/h611: debug + release uyarısız (-Werror) derlenir; fallback FS/scope
#   bitleri ve yerel nox_ll_ruleset_attr sözleşmesi probe ile doğrulanır.
# Abstract Unix EPERM davranışı gerçek kernel gerektirdiği için
#   tests/test_landlock_rights.c entegrasyon testinde doğrulanır.
# Sahte header'lar yalnız -I ile öne alınır; gerçek sistem header'ı değişmez.
#
# Kullanım: make test (otomatik) veya tests/test_landlock_old_header.sh

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-gcc}"
WORKDIR="$(mktemp -d /tmp/nox_ll_oldhdr_XXXXXX)"
FAIL=0
trap 'rm -rf "$WORKDIR"' EXIT

fail() {
    echo "HATA: $1"
    FAIL=1
}

# make_fake_header <ad> <refer> <truncate> <tcp_net> <ioctl_dev> <scope>
# 1 = makro/alan bu header sürümünde mevcut, 0 = yok.
make_fake_header() {
    local name="$1" has_refer="$2" has_truncate="$3"
    local has_tcp="$4" has_ioctl="$5" has_scope="$6"
    local inc="$WORKDIR/$name/linux"
    mkdir -p "$inc" || return 1

    {
        cat <<'EOF'
/* Sahte linux/landlock.h — sürüm matrisi için minimal UAPI. */
#ifndef _LINUX_LANDLOCK_H
#define _LINUX_LANDLOCK_H

#include <linux/types.h>

#define LANDLOCK_ACCESS_FS_EXECUTE     (1ULL << 0)
#define LANDLOCK_ACCESS_FS_WRITE_FILE  (1ULL << 1)
#define LANDLOCK_ACCESS_FS_READ_FILE   (1ULL << 2)
#define LANDLOCK_ACCESS_FS_READ_DIR    (1ULL << 3)
#define LANDLOCK_ACCESS_FS_REMOVE_DIR  (1ULL << 4)
#define LANDLOCK_ACCESS_FS_REMOVE_FILE (1ULL << 5)
#define LANDLOCK_ACCESS_FS_MAKE_CHAR   (1ULL << 6)
#define LANDLOCK_ACCESS_FS_MAKE_DIR    (1ULL << 7)
#define LANDLOCK_ACCESS_FS_MAKE_REG    (1ULL << 8)
#define LANDLOCK_ACCESS_FS_MAKE_SOCK   (1ULL << 9)
#define LANDLOCK_ACCESS_FS_MAKE_FIFO   (1ULL << 10)
#define LANDLOCK_ACCESS_FS_MAKE_BLOCK  (1ULL << 11)
#define LANDLOCK_ACCESS_FS_MAKE_SYM    (1ULL << 12)
EOF
        if [ "$has_refer" = 1 ]; then
            printf '%s\n' \
                '#define LANDLOCK_ACCESS_FS_REFER       (1ULL << 13)'
        fi
        if [ "$has_truncate" = 1 ]; then
            printf '%s\n' \
                '#define LANDLOCK_ACCESS_FS_TRUNCATE    (1ULL << 14)'
        fi
        if [ "$has_ioctl" = 1 ]; then
            printf '%s\n' \
                '#define LANDLOCK_ACCESS_FS_IOCTL_DEV   (1ULL << 15)'
        fi
        if [ "$has_tcp" = 1 ]; then
            cat <<'EOF'

#define LANDLOCK_ACCESS_NET_BIND_TCP    (1ULL << 0)
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)
EOF
        fi
        if [ "$has_scope" = 1 ]; then
            cat <<'EOF'

#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
EOF
        fi
        cat <<'EOF'

#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)

struct landlock_ruleset_attr {
    __u64 handled_access_fs;
EOF
        if [ "$has_tcp" = 1 ]; then
            printf '%s\n' '    __u64 handled_access_net;'
        fi
        if [ "$has_scope" = 1 ]; then
            printf '%s\n' '    __u64 scoped;'
        fi
        cat <<'EOF'
};

enum landlock_rule_type {
    LANDLOCK_RULE_PATH_BENEATH = 1,
};

struct landlock_path_beneath_attr {
    __u64 allowed_access;
    __s32 parent_fd;
} __attribute__((packed));

#endif /* _LINUX_LANDLOCK_H */
EOF
    } >"$inc/landlock.h"
}

# compile_landlock <inc> <log> [extra compiler flags...]
compile_landlock() {
    local inc="$1" log="$2"
    shift 2
    LC_ALL=C "$CC" "$@" -std=c23 -Wall -Wextra -Wpedantic -Wundef \
        -I"$inc" -I"$ROOT/include" -fsyntax-only \
        "$ROOT/src/landlock_sandbox.c" >"$log" 2>&1
}

check_pre67_header() {
    local name="$1"
    local inc="$WORKDIR/$name"

    compile_landlock "$inc" "$WORKDIR/$name.debug.log" -O0 -DDEBUG
    local rc_dbg=$?
    if [ "$rc_dbg" -ne 0 ]; then
        fail "$name: eski header debug derlemesi başarısız (rc=$rc_dbg)"
        cat "$WORKDIR/$name.debug.log"
    elif ! grep -q "lacks Landlock network rights" \
            "$WORKDIR/$name.debug.log"; then
        fail "$name: debug derlemesinde beklenen #warning yok"
        cat "$WORKDIR/$name.debug.log"
    else
        echo "PASS: $name debug — #warning ile derlendi"
    fi

    compile_landlock "$inc" "$WORKDIR/$name.release.log" -O2 -DNDEBUG
    local rc_rel=$?
    if [ "$rc_rel" -eq 0 ]; then
        fail "$name: eski header release derlemesi #error vermedi"
    elif ! grep -q "Release build requires Landlock network rights" \
            "$WORKDIR/$name.release.log"; then
        fail "$name: release hatası beklenen #error değil"
        cat "$WORKDIR/$name.release.log"
    else
        echo "PASS: $name release — #error ile durdu"
    fi

    compile_landlock "$inc" "$WORKDIR/$name.android.log" \
        -O2 -DNDEBUG -DNOX_PLATFORM_ANDROID
    local rc_android=$?
    if [ "$rc_android" -ne 0 ]; then
        fail "$name: Android/NOX_NO_LANDLOCK profili eski header'dan etkilendi"
        cat "$WORKDIR/$name.android.log"
    elif grep -q "Landlock network rights" "$WORKDIR/$name.android.log"; then
        fail "$name: Android profili Landlock ağ kapısı uyarısı/hata verdi"
        cat "$WORKDIR/$name.android.log"
    else
        echo "PASS: $name Android/NOX_NO_LANDLOCK — ağ kapısı devre dışı"
    fi
}

check_net_header() {
    local name="$1"
    local inc="$WORKDIR/$name"
    local log="$WORKDIR/$name.compile.log"

    compile_landlock "$inc" "$log" -O0 -DDEBUG -Werror
    local rc_dbg=$?
    if [ "$rc_dbg" -ne 0 ]; then
        fail "$name: debug derlemesi uyarısız geçmedi (rc=$rc_dbg)"
        cat "$log"
    else
        echo "PASS: $name debug — uyarısız derlendi"
    fi

    compile_landlock "$inc" "$log" -O2 -DNDEBUG -Werror
    local rc_rel=$?
    if [ "$rc_rel" -ne 0 ]; then
        fail "$name: release derlemesi uyarısız geçmedi (rc=$rc_rel)"
        cat "$log"
    else
        echo "PASS: $name release — uyarısız derlendi"
    fi

    compile_landlock "$inc" "$log" \
        -O2 -DNDEBUG -DNOX_PLATFORM_ANDROID -Werror
    local rc_android=$?
    if [ "$rc_android" -ne 0 ]; then
        fail "$name: Android derlemesi uyarısız geçmedi (rc=$rc_android)"
        cat "$log"
    else
        echo "PASS: $name Android/NOX_NO_LANDLOCK — uyarısız derlendi"
    fi
}

# Fallback sabitleri + yerel ABI-stabil ruleset attr sözleşmesi.
# Eski header'da net/scoped alanı olmasa bile runtime ABI>=6 scope biti
# gonderilebilmeli; probe yalnız header'ı derler, gerçek kernel gerektirmez.
check_fallback_probe() {
    local name="$1"
    local inc="$WORKDIR/$name"
    local src="$WORKDIR/${name}_probe.c"
    local bin="$WORKDIR/${name}_probe"

    cat >"$src" <<'EOF'
#include "landlock_sandbox.h"

#if !NOX_LL_NET_RIGHTS_AVAILABLE
#error "h67/h611 icin net fallback makrolari mevcut olmali"
#endif

NOX_STATIC_ASSERT(LANDLOCK_ACCESS_FS_REFER == (1ULL << 13),
                  "REFER fallback degeri");
NOX_STATIC_ASSERT(LANDLOCK_ACCESS_FS_TRUNCATE == (1ULL << 14),
                  "TRUNCATE fallback degeri");
NOX_STATIC_ASSERT(LANDLOCK_ACCESS_FS_IOCTL_DEV == (1ULL << 15),
                  "IOCTL_DEV fallback degeri");
NOX_STATIC_ASSERT(LANDLOCK_ACCESS_FS_RESOLVE_UNIX == (1ULL << 16),
                  "RESOLVE_UNIX fallback degeri");
NOX_STATIC_ASSERT(LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET == (1ULL << 0),
                  "SCOPE_ABSTRACT_UNIX_SOCKET fallback degeri");
NOX_STATIC_ASSERT(sizeof(struct nox_ll_ruleset_attr) == 24,
                  "ABI-stabil ruleset attr 24 byte");
NOX_STATIC_ASSERT(offsetof(struct nox_ll_ruleset_attr, handled_access_fs) == 0,
                  "handled_access_fs offset 0");
NOX_STATIC_ASSERT(offsetof(struct nox_ll_ruleset_attr, handled_access_net) == 8,
                  "handled_access_net offset 8");
NOX_STATIC_ASSERT(offsetof(struct nox_ll_ruleset_attr, scoped) == 16,
                  "scoped offset 16");

int main(void) {
    const __u64 all_fs =
        NOX_LL_BASE_RIGHTS |
        LANDLOCK_ACCESS_FS_REFER |
        LANDLOCK_ACCESS_FS_TRUNCATE |
        LANDLOCK_ACCESS_FS_IOCTL_DEV |
        LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
    const __u64 all_net =
        LANDLOCK_ACCESS_NET_BIND_TCP |
        LANDLOCK_ACCESS_NET_CONNECT_TCP |
        LANDLOCK_ACCESS_NET_BIND_UDP |
        LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP;

    struct nox_ll_ruleset_attr attr = {
        .handled_access_fs = all_fs,
        .handled_access_net = all_net,
        .scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET,
    };

    if (sizeof(attr) != 24)
        return 1;
    if (attr.handled_access_fs != 0x1ffffULL)
        return 2;
    if (attr.handled_access_net != 0xfULL)
        return 3;
    if (attr.scoped != 0x1ULL)
        return 4;
    return 0;
}
EOF

    if ! LC_ALL=C "$CC" -std=c23 -Wall -Wextra -Wpedantic -Wundef -Werror \
            -I"$inc" -I"$ROOT/include" "$src" -o "$bin" \
            >"$WORKDIR/$name.probe.log" 2>&1; then
        fail "$name: fallback/struct probe derlenemedi"
        cat "$WORKDIR/$name.probe.log"
        return
    fi
    if ! "$bin"; then
        fail "$name: fallback/struct probe çalışırken hatalı döndü"
        return
    fi
    echo "PASS: $name fallback sabitleri + nox_ll_ruleset_attr probe"
}

echo "=== test_landlock_old_header.sh ==="

if [ ! -f "$ROOT/src/landlock_sandbox.c" ] || \
   [ ! -f "$ROOT/include/landlock_sandbox.h" ]; then
    echo "HATA: Landlock kaynakları bulunamadı: $ROOT"
    exit 1
fi

# ad refer truncate tcp ioctl scope
make_fake_header h513 0 0 0 0 0 || exit 1
make_fake_header h601 1 0 0 0 0 || exit 1
make_fake_header h62  1 1 0 0 0 || exit 1
make_fake_header h67  1 1 1 0 0 || exit 1
make_fake_header h611 1 1 1 1 0 || exit 1

for name in h513 h601 h62; do
    check_pre67_header "$name"
done
for name in h67 h611; do
    check_net_header "$name"
    check_fallback_probe "$name"
done

if [ "$FAIL" -eq 0 ]; then
    echo "PASS: Landlock eski-header matrisi (h513/h601/h62 pre-6.7 kapısı; h67/h611 fallback + uyarısız)"
fi

exit "$FAIL"
