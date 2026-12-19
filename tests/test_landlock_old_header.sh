#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# test_landlock_old_header.sh — eski linux/landlock.h kapısı regresyonu
#
# Amaç: LANDLOCK_ACCESS_NET_* makroları olmayan pre-6.7 header ile
#   - debug build (-DDEBUG) derlenir ve #warning basar,
#   - release build (-DNDEBUG) #error ile durur,
#   - Android/NOX_NO_LANDLOCK profili bu kapıdan etkilenmez.
# Sahte header yalnız -I ile öne alınır; gerçek sistem header'ı değişmez.
#
# Kullanım: make test (otomatik) veya tests/test_landlock_old_header.sh

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-gcc}"
WORKDIR="$(mktemp -d /tmp/nox_ll_oldhdr_XXXXXX)"
FAKEINC="$WORKDIR/fakeinc"
FAIL=0
trap 'rm -rf "$WORKDIR"' EXIT

fail() {
    echo "HATA: $1"
    FAIL=1
}

echo "=== test_landlock_old_header.sh ==="

if [ ! -f "$ROOT/src/landlock_sandbox.c" ] || \
   [ ! -f "$ROOT/include/landlock_sandbox.h" ]; then
    echo "HATA: Landlock kaynakları bulunamadı: $ROOT"
    exit 1
fi

mkdir -p "$FAKEINC/linux" || exit 1
cat >"$FAKEINC/linux/landlock.h" <<'EOF'
/* Pre-6.7 linux/landlock.h simülasyonu: ağ alanı ve hakları yok. */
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
#define LANDLOCK_ACCESS_FS_REFER       (1ULL << 13)
#define LANDLOCK_ACCESS_FS_TRUNCATE    (1ULL << 14)

#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)

struct landlock_ruleset_attr {
    __u64 handled_access_fs;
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

COMMON_FLAGS=(-std=c23 -Wall -Wextra -Wpedantic -Wundef
              -I"$FAKEINC" -I"$ROOT/include" -fsyntax-only
              "$ROOT/src/landlock_sandbox.c")

# 1) Debug build: uyarı ile devam etmeli.
LC_ALL=C "$CC" -O0 -DDEBUG "${COMMON_FLAGS[@]}" \
    >"$WORKDIR/debug.log" 2>&1
rc_dbg=$?
if [ "$rc_dbg" -ne 0 ]; then
    fail "eski header debug derlemesi başarısız (rc=$rc_dbg)"
    cat "$WORKDIR/debug.log"
elif ! grep -q "lacks Landlock network rights" "$WORKDIR/debug.log"; then
    fail "eski header debug derlemesinde beklenen #warning yok"
    cat "$WORKDIR/debug.log"
else
    echo "PASS: debug eski header — #warning ile derlendi"
fi

# 2) Release build: #error ile durmalı.
LC_ALL=C "$CC" -O2 -DNDEBUG "${COMMON_FLAGS[@]}" \
    >"$WORKDIR/release.log" 2>&1
rc_rel=$?
if [ "$rc_rel" -eq 0 ]; then
    fail "eski header release derlemesi #error vermedi"
elif ! grep -q "Release build requires Landlock network rights" \
        "$WORKDIR/release.log"; then
    fail "eski header release hatası beklenen #error değil"
    cat "$WORKDIR/release.log"
else
    echo "PASS: release eski header — #error ile durdu"
fi

# 3) Android profili: NOX_NO_LANDLOCK sayesinde kapı devre dışı.
LC_ALL=C "$CC" -O2 -DNDEBUG -DNOX_PLATFORM_ANDROID "${COMMON_FLAGS[@]}" \
    >"$WORKDIR/android.log" 2>&1
rc_android=$?
if [ "$rc_android" -ne 0 ]; then
    fail "Android/NOX_NO_LANDLOCK profili eski header'dan etkilendi"
    cat "$WORKDIR/android.log"
elif grep -q "Landlock network rights" "$WORKDIR/android.log"; then
    fail "Android profili Landlock ağ kapısı uyarısı/hata verdi"
    cat "$WORKDIR/android.log"
else
    echo "PASS: Android/NOX_NO_LANDLOCK — ağ kapısı devre dışı"
fi

if [ "$FAIL" -eq 0 ]; then
    echo "PASS: Landlock eski-header kapısı (debug #warning / release #error / Android muaf)"
fi

exit "$FAIL"
