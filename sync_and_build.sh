#!/bin/bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${PROJECT_ROOT}"

echo "=== 0. Checking Build Prerequisites ==="
REQUIRED_TOOLS=(git gcc make autoconf automake autopoint pkg-config python3 pip3 cargo rustc wget file)
MISSING=()
for tool in "${REQUIRED_TOOLS[@]}"; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        MISSING+=("${tool}")
    fi
done
if [ "${#MISSING[@]}" -gt 0 ]; then
    echo "[FAIL] Missing required tools: ${MISSING[*]}" >&2
    echo "       See README.md for distribution package installation commands." >&2
    exit 1
fi

echo "=== 1. Syncing PQ-Tool & Upstream GnuPG Source ==="
if [ -d "${PROJECT_ROOT}/.git" ] && git remote get-url origin >/dev/null 2>&1; then
    if git diff --quiet && git diff --cached --quiet; then
        git pull --ff-only || echo "[WARN] Could not fast-forward pq-tool origin; continuing with local tree."
    else
        echo "[INFO] Local uncommitted changes in pq-tool; skipping git pull."
    fi
fi

PLAY_DIR="${PROJECT_ROOT}/PLAY"
SRC_DIR="${PLAY_DIR}/src"
BUILD_DIR="${PLAY_DIR}/build"
INST_DIR="${PLAY_DIR}/inst"
GNUPG_SRC="${SRC_DIR}/gnupg"

mkdir -p "${SRC_DIR}" "${BUILD_DIR}" "${INST_DIR}"

if [ -d "${GNUPG_SRC}/.git" ] && [ "$(git -C "${GNUPG_SRC}" rev-parse --show-toplevel 2>/dev/null || true)" = "${GNUPG_SRC}" ]; then
    git -C "${GNUPG_SRC}" fetch origin
    git -C "${GNUPG_SRC}" checkout -B master origin/master
else
    rm -rf "${GNUPG_SRC}"
    git clone https://github.com/gpg/gnupg.git "${GNUPG_SRC}"
fi

echo "=== 2. Preparing Contained PLAY Build Environment ==="
export PATH="${INST_DIR}/bin:${PATH}"
export PKG_CONFIG_PATH="${INST_DIR}/lib/pkgconfig"
export LD_LIBRARY_PATH="${INST_DIR}/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
export SYSROOT="${INST_DIR}"

(
    cd "${GNUPG_SRC}"
    if [ -f Makefile ]; then
        make distclean || true
    fi
    rm -f config.log config.status config.h stamp-h1
    ./autogen.sh
)

# Build/update any GnuPG dependency in PLAY/inst if missing or older than configure.ac requires
ensure_dep() {
    local var_name="$1"
    local pc_name="$2"
    local pkg="$3"
    local branch="$4"
    shift 4
    local extra_cfg=("$@")

    local req_ver
    req_ver=$(sed -n "s/^${var_name}=//p" "${GNUPG_SRC}/configure.ac" | head -n1)
    local up_to_date=0
    if [ -n "${req_ver}" ] && \
       PKG_CONFIG_LIBDIR="${INST_DIR}/lib/pkgconfig" PKG_CONFIG_PATH="" \
           pkg-config --atleast-version="${req_ver}" "${pc_name}" 2>/dev/null; then
        up_to_date=1
    fi

    # GnuPG's mlk768 (RFC 9980 ML-KEM-768 + X25519) requires curve "ietf25" in libgcrypt
    if [ "${pkg}" = "libgcrypt" ] && [ "${up_to_date}" -eq 1 ]; then
        if ! strings "${INST_DIR}/lib/libgcrypt.so.20" 2>/dev/null | grep -q "^ietf25$"; then
            echo "[BUILD] Cached libgcrypt lacks RFC 9980 curve ietf25; rebuilding..."
            up_to_date=0
        fi
    fi

    if [ "${up_to_date}" -eq 1 ]; then
        echo "[ OK ] ${pkg} in PLAY/inst satisfies >= ${req_ver}"
        return 0
    fi

    echo "[BUILD] Updating ${pkg} in PLAY/inst (requires >= ${req_ver})..."
    local pkg_src="${SRC_DIR}/${pkg}"
    local pkg_bld="${BUILD_DIR}/${pkg}"
    local repo_url="https://github.com/gpg/${pkg}.git"
    local top_dir=""
    if [ -e "${pkg_src}/.git" ]; then
        top_dir=$(git -C "${pkg_src}" rev-parse --show-toplevel 2>/dev/null || true)
    fi

    if [ "${top_dir}" = "${pkg_src}" ]; then
        git -C "${pkg_src}" remote set-url origin "${repo_url}"
        git -C "${pkg_src}" fetch origin
        if [ -n "${branch}" ]; then
            git -C "${pkg_src}" checkout -B "${branch}" "origin/${branch}"
        else
            git -C "${pkg_src}" pull --ff-only
        fi
    else
        rm -rf "${pkg_src}"
        if [ -n "${branch}" ]; then
            git clone -b "${branch}" "${repo_url}" "${pkg_src}"
        else
            git clone "${repo_url}" "${pkg_src}"
        fi
    fi

    rm -rf "${pkg_bld}"
    mkdir -p "${pkg_bld}"

    (
        cd "${pkg_src}"
        AUTOGEN_SH_SILENT=1 ./autogen.sh
    )

    local doc_opt=()
    if "${pkg_src}/configure" --help 2>/dev/null | grep -q -- '--disable-doc'; then
        doc_opt=(--disable-doc)
    fi

    (
        cd "${pkg_bld}"
        "${pkg_src}/configure" \
            --enable-maintainer-mode \
            --prefix="${INST_DIR}" \
            "${doc_opt[@]}" \
            "${extra_cfg[@]}"
        make -j"$(nproc)"
        make install-strip
    )
}

ensure_dep NEED_GPGRT_VERSION     gpg-error libgpg-error ""                    --enable-static
ensure_dep NEED_NPTH_VERSION      npth      npth         ""                    --enable-static
ensure_dep NEED_LIBASSUAN_VERSION libassuan libassuan    ""                    --enable-static --with-libgpg-error-prefix="${INST_DIR}"
ensure_dep NEED_LIBGCRYPT_VERSION libgcrypt libgcrypt    LIBGCRYPT-1.12-BRANCH --disable-static --with-libgpg-error-prefix="${INST_DIR}"
ensure_dep NEED_KSBA_VERSION      ksba      libksba      ""                    --disable-static --with-libgpg-error-prefix="${INST_DIR}"
ensure_dep NEED_NTBTLS_VERSION    ntbtls    ntbtls       ""                    --with-libgpg-error-prefix="${INST_DIR}" --with-libgcrypt-prefix="${INST_DIR}" --with-libksba-prefix="${INST_DIR}"

echo "=== 3. Building and Installing GnuPG Core into PLAY/inst ==="
rm -rf "${BUILD_DIR}/gnupg"
mkdir -p "${BUILD_DIR}/gnupg"
(
    cd "${BUILD_DIR}/gnupg"
    "${GNUPG_SRC}/configure" \
        --enable-maintainer-mode \
        --prefix="${INST_DIR}" \
        --disable-g13 \
        --enable-wks-tools \
        --disable-doc \
        --with-libgpg-error-prefix="${INST_DIR}" \
        --with-libgcrypt-prefix="${INST_DIR}" \
        --with-libassuan-prefix="${INST_DIR}" \
        --with-libksba-prefix="${INST_DIR}" \
        --with-npth-prefix="${INST_DIR}" \
        --with-ntbtls-prefix="${INST_DIR}"
    make -j"$(nproc)"
    make install-strip
)

echo "=== 4. Building rsop & rpgp-keygen (rPGP / RFC 9980 Full PQC Hybrid) into PLAY/inst ==="
if [ -x "${INST_DIR}/bin/rsop" ]; then
    echo "[ OK ] rsop in PLAY/inst ($("${INST_DIR}/bin/rsop" version))"
else
    cargo install --locked --root "${INST_DIR}" rsop
fi

cargo install --locked --path "${PROJECT_ROOT}/appimage-build/rpgp-keygen" --root "${INST_DIR}"

echo "=== 5. Packaging PQ-Tool AppImage ==="
cd "${PROJECT_ROOT}/appimage-build"
./build_appimage.sh

echo "=== Success! ==="
echo "The updated AppImage is ready in appimage-build/"
