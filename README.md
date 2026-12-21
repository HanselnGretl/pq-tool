# PQ-Tool

<img width="904" height="732" alt="PQ-TOOL" src="https://github.com/user-attachments/assets/414f5d4f-ff06-436d-8660-5603026ff8e2" />


A PyQt6 desktop GUI and self-contained AppImage builder for Post-Quantum OpenPGP key management, messaging, and file encryption/signing.

## Supported Cryptography

* **Full PQC Hybrid (`rPGP` / `rsop`, RFC 9580 + RFC 9980):**
  * **Primary / Signing:** `ML-DSA-65 + Ed25519` (v6 keys)
  * **Encryption Subkey:** `ML-KEM-768 + X25519` (SEIPDv2 AEAD)
* **GnuPG RFC 9980 (experimental `--allow-9980`):**
  * `mlk768` (`Ed25519` v6 + `ML-KEM-768 + X25519`)
  * `mlk1024` (`Ed25519` v6 + `ML-KEM-1024 + X448`)
* **GnuPG LibrePGP & Classical:**
  * `kyber` / `kyber768` (`Ed25519` + `Kyber-768 / BrainpoolP256r1`)
  * `kyber1024` (`Ed25519` + `Kyber-1024 / BrainpoolP384r1`)
  * `EdDSA + ECDH` (`Ed25519` + `Curve25519`)
* **Key Expiration Presets:**
  * `Non Expiry`, `3 Months`, `6 Months`, `1 Year`, `2 Years`, and `Custom...` (`Nd`, `Nw`, `Nm`, `Ny`, or `0`).

## Prerequisites

All GnuPG dependencies (`libgpg-error`, `npth`, `libassuan`, `libgcrypt`, `libksba`, `ntbtls`), `gnupg`, `rsop`, and `rpgp-keygen` are compiled and installed into `PLAY/inst/` without modifying system packages.

Install build tools (requires Rust `>= 1.89`):

**Ubuntu / Debian:**
```bash
sudo apt-get update && sudo apt-get install -y \
  git build-essential autoconf automake autopoint libtool pkg-config \
  texinfo bison flex zlib1g-dev libbz2-dev libsqlite3-dev libreadline-dev \
  libgnutls28-dev python3 python3-pip wget file
```

**Arch Linux:**
```bash
sudo pacman -S --needed \
  base-devel git autoconf automake gettext pkgconf texinfo \
  zlib bzip2 sqlite readline gnutls python python-pip wget file rust
```

**Fedora:**
```bash
sudo dnf install -y \
  git gcc make autoconf automake gettext-devel libtool pkgconf-pkg-config \
  texinfo zlib-devel bzip2-devel sqlite-devel readline-devel gnutls-devel \
  python3 python3-pip wget file rust cargo
```

## Build & Update

```bash
chmod +x sync_and_build.sh appimage-build/build_appimage.sh
./sync_and_build.sh
```

`sync_and_build.sh` will:
1. Clone/update upstream GnuPG and its dependencies into `PLAY/src/` and build them into `PLAY/inst/`.
2. Build `rsop` and `rpgp-keygen` into `PLAY/inst/bin/`.
3. Package everything (including PyQt6 and Qt6 plugins) into `appimage-build/PQTool-x86_64.AppImage`.

## Run

Run the AppImage:
```bash
./appimage-build/PQTool-x86_64.AppImage
```

Or run directly from source during development:
```bash
python3 pq_tool.py
```

By default, the AppImage stores keys in `~/.config/pqtool/gnupg` (override with `GNUPGHOME=/path/to/home ./PQTool-x86_64.AppImage`).


