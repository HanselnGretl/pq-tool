#!/bin/bash
# =============================================================================
# PQTool AppImage Builder — GnuPG + rPGP (Post-Quantum Hybrid)
# =============================================================================
# Run this from the appimage-build/ directory:
#   cd appimage-build && bash build_appimage.sh
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GNUPG_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
INST_DIR="${GNUPG_ROOT}/PLAY/inst"
export LD_LIBRARY_PATH="${INST_DIR}/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
APPDIR="${SCRIPT_DIR}/PQTool.AppDir"
ARCH="$(uname -m)"
APPIMAGE_NAME="PQTool-${ARCH}.AppImage"

# Colour helpers
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
ok()    { echo -e "${GREEN}[ OK ]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
die()   { echo -e "${RED}[FAIL]${NC}  $*" >&2; exit 1; }

echo ""
echo -e "${CYAN}=====================================================${NC}"
echo -e "${CYAN}   PQTool AppImage Builder — GnuPG + Kyber/PQ        ${NC}"
echo -e "${CYAN}=====================================================${NC}"
echo ""

# ---------------------------------------------------------------------------
# Sanity checks
# ---------------------------------------------------------------------------
[[ -f "${GNUPG_ROOT}/pq_tool.py" ]]      || die "pq_tool.py not found in ${GNUPG_ROOT}"
[[ -d "${INST_DIR}/bin" ]]               || die "PLAY/inst/bin not found — run ./sync_and_build.sh first"
[[ -x "${INST_DIR}/bin/gpg" ]]           || die "gpg binary not found in ${INST_DIR}/bin"

GPG_VER=$("${INST_DIR}/bin/gpg" --version 2>&1 | awk 'NR==1{print $3}')
info "Using GnuPG version: ${GPG_VER}"

# ---------------------------------------------------------------------------
# Create / clean AppDir tree
# ---------------------------------------------------------------------------
info "Preparing clean AppDir layout..."
rm -rf "${APPDIR}/usr"
for d in usr/bin usr/lib usr/libexec usr/share/applications usr/share/icons/hicolor/256x256/apps; do
    mkdir -p "${APPDIR}/${d}"
done

# ---------------------------------------------------------------------------
# Copy GnuPG main binaries
# ---------------------------------------------------------------------------
info "Copying GnuPG binaries from ${INST_DIR}/bin ..."
MAIN_BINS=(gpg gpg-agent gpgconf dirmngr dirmngr-client gpg-connect-agent gpgsm gpgv)
OPT_BINS=(gpg-card gpgtar gpgsplit gpgparsemail gpg-wks-client gpg-wks-server rsop rpgp-keygen)

for b in "${MAIN_BINS[@]}"; do
    src="${INST_DIR}/bin/${b}"
    if [[ -f "${src}" ]]; then
        install -m 755 "${src}" "${APPDIR}/usr/bin/${b}"
        ok "  Installed ${b}"
    else
        warn "  Missing main binary: ${b}"
    fi
done

for b in "${OPT_BINS[@]}"; do
    src="${INST_DIR}/bin/${b}"
    if [[ -f "${src}" ]]; then
        install -m 755 "${src}" "${APPDIR}/usr/bin/${b}"
        info "  Installed optional: ${b}"
    fi
done

# ---------------------------------------------------------------------------
# Copy GnuPG libexec helpers
# ---------------------------------------------------------------------------
info "Copying GnuPG libexec helpers..."
LIBEXEC_BINS=(keyboxd scdaemon gpg-preset-passphrase gpg-protect-tool
              gpg-check-pattern tpm2daemon gpg-pair-tool gpg-auth)
for h in "${LIBEXEC_BINS[@]}"; do
    src="${INST_DIR}/libexec/${h}"
    if [[ -f "${src}" ]]; then
        install -m 755 "${src}" "${APPDIR}/usr/libexec/${h}"
        ok "  Installed ${h}"
    fi
done

# ---------------------------------------------------------------------------
# Copy pq_tool.py
# ---------------------------------------------------------------------------
info "Copying pq_tool.py..."
install -m 755 "${GNUPG_ROOT}/pq_tool.py" "${APPDIR}/usr/bin/pq_tool.py"
ok "  pq_tool.py installed"

# ---------------------------------------------------------------------------
# Python / PyQt6 environment
# ---------------------------------------------------------------------------
PY_SITE="${APPDIR}/usr/lib/python3/site-packages"
mkdir -p "${PY_SITE}"

info "Installing PyQt6 into AppDir Python site-packages..."
pip3 install --quiet --target="${PY_SITE}" PyQt6 || \
    die "Failed to install PyQt6"
ok "PyQt6 installed"

# Copy Qt platform plugins (essential for display)
info "Locating Qt6 plugin path..."
QT_PLUGIN_PATH=$(PYTHONPATH="${PY_SITE}" python3 -c \
    "from PyQt6.QtCore import QLibraryInfo; \
     print(QLibraryInfo.path(QLibraryInfo.LibraryPath.PluginsPath))" 2>/dev/null || true)

if [[ -n "${QT_PLUGIN_PATH}" && -d "${QT_PLUGIN_PATH}" ]]; then
    mkdir -p "${APPDIR}/usr/lib/qt6/plugins"
    cp -r "${QT_PLUGIN_PATH}/." "${APPDIR}/usr/lib/qt6/plugins/" 2>/dev/null || true
    ok "Qt plugins copied from ${QT_PLUGIN_PATH}"
else
    warn "Qt plugin path not found — display may not work"
fi

# ---------------------------------------------------------------------------
# Bundle shared libraries
# ---------------------------------------------------------------------------
info "Bundling required shared libraries..."

# Collect all ELF files to scan
SCAN_PATHS=()
for d in "${APPDIR}/usr/bin" "${APPDIR}/usr/libexec" "${APPDIR}/usr/lib/qt6/plugins" \
         "${APPDIR}/usr/lib/python3/site-packages/PyQt6"; do
    [[ -d "${d}" ]] && SCAN_PATHS+=("${d}")
done

# Library include/exclude patterns (using basic ERE — no -P flag needed)
# Include: Qt, XCB, ICU, DBus, Wayland, X11, xkbcommon, image/font libs,
#          GnuPG stack, TLS, compression, readline
INCLUDE_LIBS=(
    libQt libxcb libXcb libX11 libXext libXrender libXfixes libXi
    libicu libdbus libwayland libxkbcommon
    libpng libharfbuzz libfreetype libgraphite libbz2 liblzma
    libexpat libfontconfig libzstd libbrotli libxml2
    libgpg-error libgcrypt libassuan libksba libnpth
    libsqlite3 libreadline libhistory libtinfo libncurses
    libgnutls libnettle libhogweed libgmp libp11-kit
    libtasn1 libunistring libidn2 libntbtls
    libpcre libssl libcrypto
)

# Exclude: core glibc / linker objects that MUST come from the host
EXCLUDE_LIBS=(libgcc_s libm. libc. libpthread libdl. librt. ld-linux)

lib_is_included() {
    local name="$1"
    local pat
    for pat in "${INCLUDE_LIBS[@]}"; do
        if [[ "${name}" == *"${pat}"* ]]; then
            # double-check it's not excluded
            local ex
            for ex in "${EXCLUDE_LIBS[@]}"; do
                [[ "${name}" == *"${ex}"* ]] && return 1
            done
            return 0
        fi
    done
    return 1
}

BUNDLED=0
while IFS= read -r lib; do
    LIBNAME="$(basename "${lib}")"
    if lib_is_included "${LIBNAME}"; then
        if [[ ! -f "${APPDIR}/usr/lib/${LIBNAME}" ]]; then
            cp -L "${lib}" "${APPDIR}/usr/lib/${LIBNAME}" 2>/dev/null && \
                { info "  Bundled ${LIBNAME}"; BUNDLED=$(( BUNDLED + 1 )); } || true
        fi
    fi
done < <(
    find "${SCAN_PATHS[@]}" -type f 2>/dev/null \
    | xargs -r ldd 2>/dev/null \
    | grep "=> /" \
    | awk '{print $3}' \
    | sort -u
)
ok "Bundled ${BUNDLED} shared libraries"

# Also copy GnuPG static dependency shared libs from PLAY/inst if present
while IFS= read -r lib; do
    [[ -f "${lib}" ]] || continue
    LIBNAME="$(basename "${lib}")"
    if [[ ! -f "${APPDIR}/usr/lib/${LIBNAME}" ]]; then
        cp -L "${lib}" "${APPDIR}/usr/lib/${LIBNAME}" 2>/dev/null && \
            info "  Bundled PLAY lib: ${LIBNAME}" || true
    fi
done < <(find "${INST_DIR}/lib" -maxdepth 1 -name '*.so*' -type f 2>/dev/null)

# ---------------------------------------------------------------------------
# AppRun
# ---------------------------------------------------------------------------
info "Writing AppRun..."
cat > "${APPDIR}/AppRun" <<'APPRUN'
#!/bin/bash
# AppRun — entry point for PQTool AppImage
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

export APPDIR="${HERE}"
export PATH="${HERE}/usr/bin:${PATH}"
export LD_LIBRARY_PATH="${HERE}/usr/lib:${LD_LIBRARY_PATH:-}"
export PYTHONPATH="${HERE}/usr/lib/python3/site-packages:${PYTHONPATH:-}"
export QT_PLUGIN_PATH="${HERE}/usr/lib/qt6/plugins"
export QT_QPA_PLATFORM_PLUGIN_PATH="${HERE}/usr/lib/qt6/plugins/platforms"
export QT_LOGGING_RULES="*.debug=false;qt.qpa.*=false"
export QT_QPA_PLATFORMTHEME=""
export XDG_DATA_DIRS="${HERE}/usr/share:${XDG_DATA_DIRS:-/usr/local/share:/usr/share}"

# Use a writable GNUPGHOME relative to the user's home if not already set
if [[ -z "${GNUPGHOME:-}" ]]; then
    export GNUPGHOME="${HOME}/.config/pqtool/gnupg"
    mkdir -p "${GNUPGHOME}"
    chmod 700 "${GNUPGHOME}"
fi

exec python3 "${HERE}/usr/bin/pq_tool.py" "$@"
APPRUN
chmod +x "${APPDIR}/AppRun"
ok "AppRun written"

# ---------------------------------------------------------------------------
# .desktop file
# ---------------------------------------------------------------------------
info "Writing .desktop file..."
cat > "${APPDIR}/pqtool.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=PQTool
GenericName=Post-Quantum GPG Tool
Comment=GnuPG key management with Post-Quantum (Kyber) cryptography
Exec=AppRun
Icon=pqtool
Terminal=false
Categories=Security;Utility;
Keywords=gpg;pgp;kyber;post-quantum;encryption;
StartupNotify=true
DESKTOP
cp "${APPDIR}/pqtool.desktop" "${APPDIR}/usr/share/applications/pqtool.desktop"
ok ".desktop file written"

# ---------------------------------------------------------------------------
# Icon (generate or use existing)
# ---------------------------------------------------------------------------
info "Checking icon..."
if [[ ! -f "${APPDIR}/pqtool.png" ]]; then
    if command -v convert &>/dev/null; then
        convert -size 256x256 \
            gradient:"#1a1a2e-#16213e" \
            -pointsize 68 -fill '#00d4ff' -gravity Center \
            -annotate +0-20 "PQ" \
            -pointsize 22 -fill '#a0c4ff' \
            -annotate +0+45 "GPG Tool" \
            "${APPDIR}/pqtool.png" 2>/dev/null && ok "Generated icon" || \
            warn "ImageMagick failed; using placeholder"
    fi
    if [[ ! -f "${APPDIR}/pqtool.png" ]]; then
        # Minimal 1×1 transparent PNG as fallback
        printf '\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x01\x00\x00\x00\x01\x00\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82' \
            > "${APPDIR}/pqtool.png"
        warn "Using minimal fallback icon"
    fi
fi
cp "${APPDIR}/pqtool.png" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/pqtool.png" 2>/dev/null || true
cp "${APPDIR}/pqtool.png" "${APPDIR}/.DirIcon" 2>/dev/null || true

# ---------------------------------------------------------------------------
# Download appimagetool if missing
# ---------------------------------------------------------------------------
APPIMAGETOOL="${SCRIPT_DIR}/appimagetool-${ARCH}.AppImage"
if [[ ! -x "${APPIMAGETOOL}" ]]; then
    info "Downloading appimagetool for ${ARCH}..."
    wget -q --show-progress \
        "https://github.com/AppImage/AppImageKit/releases/download/continuous/appimagetool-${ARCH}.AppImage" \
        -O "${APPIMAGETOOL}"
    chmod +x "${APPIMAGETOOL}"
    ok "appimagetool downloaded"
fi

# ---------------------------------------------------------------------------
# Build the AppImage
# ---------------------------------------------------------------------------
info "Building AppImage: ${APPIMAGE_NAME}..."
OUTPUT="${SCRIPT_DIR}/${APPIMAGE_NAME}"
rm -f "${OUTPUT}"

ARCH="${ARCH}" "${APPIMAGETOOL}" --no-appstream "${APPDIR}" "${OUTPUT}" 2>&1

if [[ -f "${OUTPUT}" ]]; then
    chmod +x "${OUTPUT}"
    SIZE=$(du -sh "${OUTPUT}" | cut -f1)
    echo ""
    echo -e "${GREEN}=====================================================${NC}"
    echo -e "${GREEN}   BUILD COMPLETE                                     ${NC}"
    echo -e "${GREEN}=====================================================${NC}"
    ok "AppImage : ${OUTPUT}"
    ok "Size     : ${SIZE}"
    ok "GnuPG    : ${GPG_VER}"
    echo ""
    echo -e "${CYAN}Run with:${NC}  ./${APPIMAGE_NAME}"
    echo -e "${CYAN}Or:${NC}        GNUPGHOME=~/my-pq-home ./${APPIMAGE_NAME}"
    echo ""
else
    die "AppImage build failed — output file not found"
fi
