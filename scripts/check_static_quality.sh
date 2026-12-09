#!/usr/bin/env bash
# ==============================================================================
# AEGIS Critical Systems - Static Quality, Format & Safety Hygiene Gate
# ==============================================================================
set -euo pipefail

echo "[AEGIS-STATIC] Checking Rust formatting (rustfmt)..."
if cargo fmt --version >/dev/null 2>&1; then
    cargo fmt --all -- --check
    echo "[AEGIS-STATIC] rustfmt check passed."
else
    echo "[AEGIS-STATIC] FAIL: rustfmt not installed."
    exit 1
fi

echo "[AEGIS-STATIC] Running Rust Clippy pedantic workspace gate..."
cargo clippy --workspace --all-targets -- -D warnings -A unknown_lints -A clippy::chunks_exact_to_as_chunks
echo "[AEGIS-STATIC] Verifying Rust no_std release Clippy gate (aegis-parser)..."
cargo clippy --release -p aegis-parser --lib -- -D warnings -A unknown_lints -A clippy::chunks_exact_to_as_chunks

echo "[AEGIS-STATIC] Running GCC -fanalyzer C17 static safety gate..."
if gcc -fanalyzer -fsyntax-only -x c /dev/null >/dev/null 2>&1; then
    gcc -std=c17 -Wall -Wextra -Werror -fanalyzer \
        -Werror=analyzer-double-free -Werror=analyzer-use-after-free \
        -Werror=analyzer-null-dereference -Werror=analyzer-fd-leak \
        -fsyntax-only \
        -I01-hybrid-can-gateway/include \
        -I04-tactical-gcs/tmtc-daemon/include \
        01-hybrid-can-gateway/src/aegis_abi_check.c \
        01-hybrid-can-gateway/src/aegis_rt_exec.c \
        04-tactical-gcs/tmtc-daemon/src/aegis_crc32c.c \
        04-tactical-gcs/tmtc-daemon/src/aegis_tmtc_epoll.c
    echo "[AEGIS-STATIC] GCC -fanalyzer passed with zero violations."
fi

if command -v clang-format >/dev/null 2>&1; then
    echo "[AEGIS-STATIC] Checking C17/C++23 clang-format compliance..."
    clang-format --dry-run --Werror \
        $(find 01-hybrid-can-gateway 02-hil-hvbms-sim 03-lockfree-hums 04-tactical-gcs/tmtc-daemon -type f \( -name '*.c' -o -name '*.h' -o -name '*.cpp' -o -name '*.hpp' \))
fi

echo "[AEGIS-STATIC] Checking Java 21 compilation with -Xlint:all -Werror..."
mkdir -p build/java
javac --release 21 -Xlint:all -Werror -d build/java \
    $(find 04-tactical-gcs/gcs-console/src -name '*.java')

echo "[AEGIS-STATIC] Checking repository for forbidden build/secret artifacts..."
if git ls-files | grep -E '\.(o|d|a|so|class|gcda|gcno|gcov|profraw)$|(^|/)\.env(\.|$)' >/dev/null 2>&1; then
    echo "[AEGIS-STATIC] FAIL: forbidden tracked artifacts detected in Git index."
    exit 1
fi

echo "[PASS] Static quality, formatting, lint, and repository hygiene verified."
