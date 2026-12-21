#!/usr/bin/env python3
import base64
import datetime
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

# Suppress Qt D-Bus warnings
os.environ["QT_LOGGING_RULES"] = "*.debug=false;qt.qpa.*=false"
os.environ["QT_QPA_PLATFORMTHEME"] = ""

from PyQt6.QtCore import QSize, Qt, QThread, pyqtSignal
from PyQt6.QtGui import QAction, QClipboard, QColor, QIcon, QKeySequence, QPalette
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

# Configuration
# Detect if running inside AppImage
if os.environ.get("APPDIR"):
    # Running inside AppImage
    appdir = os.environ.get("APPDIR")
    DEFAULT_GPG_BIN = os.path.join(appdir, "usr", "bin", "gpg")
    DEFAULT_RSOP_BIN = os.path.join(appdir, "usr", "bin", "rsop")
    DEFAULT_RPGP_KEYGEN_BIN = os.path.join(appdir, "usr", "bin", "rpgp-keygen")
elif getattr(sys, "frozen", False):
    # Running as PyInstaller bundle
    DEFAULT_GPG_BIN = os.path.join(sys._MEIPASS, "gpg")
    DEFAULT_RSOP_BIN = os.path.join(sys._MEIPASS, "rsop")
    DEFAULT_RPGP_KEYGEN_BIN = os.path.join(sys._MEIPASS, "rpgp-keygen")
else:
    # Running as script
    DEFAULT_GPG_BIN = os.path.join(
        os.path.dirname(__file__), "PLAY", "inst", "bin", "gpg"
    )
    DEFAULT_RSOP_BIN = os.path.join(
        os.path.dirname(__file__), "PLAY", "inst", "bin", "rsop"
    )
    DEFAULT_RPGP_KEYGEN_BIN = os.path.join(
        os.path.dirname(__file__), "PLAY", "inst", "bin", "rpgp-keygen"
    )

if not os.path.exists(DEFAULT_GPG_BIN):
    # Fallback to system gpg or local gpg
    if shutil.which("gpg"):
        DEFAULT_GPG_BIN = "gpg"
    else:
        DEFAULT_GPG_BIN = "./gpg"

if not os.path.exists(DEFAULT_RSOP_BIN):
    DEFAULT_RSOP_BIN = shutil.which("rsop") or ""

if not os.path.exists(DEFAULT_RPGP_KEYGEN_BIN):
    DEFAULT_RPGP_KEYGEN_BIN = shutil.which("rpgp-keygen") or ""

DEFAULT_GNUPGHOME = os.path.join(os.getcwd(), "pq_gnupg_home")

OPENPGP_ALGO_NAMES = {
    1: "RSA",
    8: "Kyber (LibrePGP)",
    17: "DSA",
    18: "ECDH",
    19: "ECDSA",
    22: "EdDSA",
    25: "X25519",
    26: "X448",
    27: "Ed25519 (RFC9580)",
    30: "ML-DSA-65+Ed25519",
    31: "ML-DSA-87+Ed448",
    32: "SLH-DSA-SHAKE-128s",
    33: "SLH-DSA-SHAKE-128f",
    34: "SLH-DSA-SHAKE-256s",
    35: "ML-KEM-768+X25519",
    36: "ML-KEM-1024+X448",
}


def dearmor_openpgp(text):
    if isinstance(text, bytes):
        if b"-----BEGIN PGP " not in text:
            return text
        text = text.decode("utf-8", errors="replace")
    if "-----BEGIN PGP " not in text:
        return text.encode("utf-8")
    b64_lines = []
    in_body = False
    for line in text.splitlines():
        s = line.strip()
        if not in_body:
            if s == "":
                in_body = True
        else:
            if s.startswith("=") or s.startswith("-----END PGP "):
                break
            if s:
                b64_lines.append(s)
    return base64.b64decode("".join(b64_lines))


def parse_expire_spec(spec):
    s = (spec or "").strip()
    presets = {
        "Non Expiry": ("0", 0),
        "3 Months": ("3m", 90 * 86400),
        "6 Months": ("6m", 180 * 86400),
        "1 Year": ("1y", 365 * 86400),
        "2 Years": ("2y", 730 * 86400),
    }
    if s in presets:
        return presets[s]
    low = s.lower()
    if low in ("", "0", "never", "none", "non expiry", "non-expiry"):
        return ("0", 0)
    m = re.fullmatch(r"(\d+)([dwmy]?)", low)
    if not m:
        return None
    val = int(m.group(1))
    unit = m.group(2) or "d"
    if val == 0:
        return ("0", 0)
    mult = {"d": 86400, "w": 7 * 86400, "m": 30 * 86400, "y": 365 * 86400}[unit]
    return (f"{val}{unit}" if m.group(2) else str(val), val * mult)


def _parse_sig_expiration_secs(body):
    if len(body) < 8:
        return None
    sig_ver = body[0]
    sig_type = body[1]
    if sig_type not in (0x1F, 0x10, 0x11, 0x12, 0x13):
        return None
    if sig_ver == 4:
        hsub_len = int.from_bytes(body[4:6], "big")
        pos = 6
    elif sig_ver == 6:
        hsub_len = int.from_bytes(body[4:8], "big")
        pos = 8
    else:
        return None
    end = min(len(body), pos + hsub_len)
    while pos < end:
        b0 = body[pos]
        pos += 1
        if b0 < 192:
            slen = b0
        elif b0 < 255:
            if pos >= end:
                break
            slen = ((b0 - 192) << 8) + body[pos] + 192
            pos += 1
        else:
            if pos + 4 > end:
                break
            slen = int.from_bytes(body[pos : pos + 4], "big")
            pos += 4
        if slen < 1 or pos + slen > end:
            break
        stype = body[pos] & 0x7F
        payload = body[pos + 1 : pos + slen]
        pos += slen
        if stype == 9 and len(payload) == 4:
            return int.from_bytes(payload, "big")
    return None


def parse_openpgp_cert(data):
    raw = dearmor_openpgp(data)
    i = 0
    fpr = None
    created = ""
    created_ts = None
    expire_secs = None
    version = None
    pub_algo = None
    sub_algos = []
    uids = []
    has_secret = False

    while i < len(raw):
        b0 = raw[i]
        i += 1
        if not (b0 & 0x80):
            break
        if b0 & 0x40:
            tag = b0 & 0x3F
            chunks = []
            while True:
                if i >= len(raw):
                    break
                b1 = raw[i]
                i += 1
                if b1 < 192:
                    plen = b1
                    chunks.append(raw[i : i + plen])
                    i += plen
                    break
                elif b1 < 224:
                    b2 = raw[i]
                    i += 1
                    plen = ((b1 - 192) << 8) + b2 + 192
                    chunks.append(raw[i : i + plen])
                    i += plen
                    break
                elif b1 == 255:
                    plen = int.from_bytes(raw[i : i + 4], "big")
                    i += 4
                    chunks.append(raw[i : i + plen])
                    i += plen
                    break
                else:
                    plen = 1 << (b1 & 0x1F)
                    chunks.append(raw[i : i + plen])
                    i += plen
            body = b"".join(chunks)
        else:
            tag = (b0 >> 2) & 0x0F
            lt = b0 & 0x03
            if lt == 3:
                body = raw[i:]
                i = len(raw)
            else:
                n = [1, 2, 4][lt]
                plen = int.from_bytes(raw[i : i + n], "big")
                i += n
                body = raw[i : i + plen]
                i += plen

        if tag in (5, 6) and fpr is None and len(body) >= 6:
            if tag == 5:
                has_secret = True
            version = body[0]
            created_ts = int.from_bytes(body[1:5], "big")
            created = datetime.datetime.fromtimestamp(created_ts).strftime("%Y-%m-%d")
            pub_algo = body[5]
            if version == 6 and len(body) >= 10:
                pub_len = int.from_bytes(body[6:10], "big")
                pub_body = body[: 10 + pub_len]
                fpr = hashlib.sha256(
                    b"\x9b" + len(pub_body).to_bytes(4, "big") + pub_body
                ).hexdigest().upper()
            elif version == 4 and tag == 6:
                fpr = hashlib.sha1(
                    b"\x99" + len(body).to_bytes(2, "big") + body
                ).hexdigest().upper()
        elif tag == 2 and expire_secs is None:
            exp = _parse_sig_expiration_secs(body)
            if exp is not None:
                expire_secs = exp
        elif tag in (7, 14) and len(body) >= 6:
            sub_algos.append(body[5])
        elif tag == 13:
            uids.append(body.decode("utf-8", errors="replace"))

    if not fpr:
        return None

    expires = "Never"
    if created_ts is not None and expire_secs and expire_secs > 0:
        expires = datetime.datetime.fromtimestamp(created_ts + expire_secs).strftime(
            "%Y-%m-%d"
        )

    pub_name = OPENPGP_ALGO_NAMES.get(pub_algo, f"algo-{pub_algo}")
    sub_names = [OPENPGP_ALGO_NAMES.get(a, f"algo-{a}") for a in sub_algos]
    algo_label = f"{pub_name} / {' + '.join(sub_names)}" if sub_names else pub_name
    return {
        "fpr": fpr,
        "uids": uids,
        "created": created,
        "expires": expires,
        "version": version,
        "pub_algo": pub_algo,
        "sub_algos": sub_algos,
        "algo": f"rPGP v{version}: {algo_label}",
        "has_secret": has_secret,
    }


class SimpleResult:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class GPGHandler:
    def __init__(self, gpg_bin=None, gnupg_home=None, rsop_bin=None, rpgp_keygen_bin=None):
        self.gpg_bin = gpg_bin or DEFAULT_GPG_BIN
        self.rsop_bin = rsop_bin if rsop_bin is not None else DEFAULT_RSOP_BIN
        self.rpgp_keygen_bin = (
            rpgp_keygen_bin if rpgp_keygen_bin is not None else DEFAULT_RPGP_KEYGEN_BIN
        )
        self.gnupg_home = gnupg_home or DEFAULT_GNUPGHOME
        self.rsop_dir = os.path.join(self.gnupg_home, "rsop_keys")
        self.env = os.environ.copy()
        self.env["GNUPGHOME"] = self.gnupg_home
        local_lib = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "PLAY", "inst", "lib"
        )
        if (
            not os.environ.get("APPDIR")
            and not getattr(sys, "frozen", False)
            and os.path.isdir(local_lib)
        ):
            old_ld = self.env.get("LD_LIBRARY_PATH", "")
            self.env["LD_LIBRARY_PATH"] = f"{local_lib}:{old_ld}" if old_ld else local_lib
        self.ensure_home()

    def ensure_home(self):
        if not os.path.exists(self.gnupg_home):
            try:
                os.makedirs(self.gnupg_home, mode=0o700)
            except Exception as e:
                print(f"Error creating home: {e}")
        else:
            try:
                os.chmod(self.gnupg_home, 0o700)
            except OSError:
                pass
        agent_conf = os.path.join(self.gnupg_home, "gpg-agent.conf")
        if not os.path.exists(agent_conf):
            try:
                with open(agent_conf, "w") as f:
                    f.write("allow-loopback-pinentry\n")
                os.chmod(agent_conf, 0o600)
            except Exception as e:
                print(f"Error writing gpg-agent.conf: {e}")
        if not os.path.exists(self.rsop_dir):
            try:
                os.makedirs(self.rsop_dir, mode=0o700)
            except Exception as e:
                print(f"Error creating rsop_keys dir: {e}")

    def has_rsop(self):
        return bool(self.rsop_bin and (os.path.exists(self.rsop_bin) or shutil.which(self.rsop_bin)))

    def has_rpgp_keygen(self):
        return bool(
            self.rpgp_keygen_bin
            and (os.path.exists(self.rpgp_keygen_bin) or shutil.which(self.rpgp_keygen_bin))
        )

    def is_rsop_key(self, fpr):
        if not fpr:
            return False
        return os.path.exists(os.path.join(self.rsop_dir, f"{fpr}.pub.asc"))

    def _rsop_pub_paths(self):
        if not os.path.isdir(self.rsop_dir):
            return []
        return sorted(
            os.path.join(self.rsop_dir, f)
            for f in os.listdir(self.rsop_dir)
            if f.endswith(".pub.asc")
        )

    def _rsop_sec_paths(self):
        if not os.path.isdir(self.rsop_dir):
            return []
        return sorted(
            os.path.join(self.rsop_dir, f)
            for f in os.listdir(self.rsop_dir)
            if f.endswith(".sec.asc")
        )

    def _rsop_run(self, args, input_bytes=None, password=None, text_mode=True):
        if not self.has_rsop():
            return SimpleResult(1, "" if text_mode else b"", "rsop binary not found.")
        pw_path = None
        try:
            cmd = [self.rsop_bin] + list(args)
            if password:
                fd, pw_path = tempfile.mkstemp(prefix="pqtool_pw_")
                os.chmod(pw_path, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(password)
                cmd.extend(["--with-key-password", pw_path])

            if text_mode and isinstance(input_bytes, str):
                stdin_data = input_bytes
            elif not text_mode and isinstance(input_bytes, str):
                stdin_data = input_bytes.encode("utf-8")
            else:
                stdin_data = input_bytes

            res = subprocess.run(
                cmd,
                input=stdin_data,
                capture_output=True,
                text=text_mode,
                env=self.env,
            )
            return res
        except Exception as e:
            return SimpleResult(1, "" if text_mode else b"", str(e))
        finally:
            if pw_path and os.path.exists(pw_path):
                try:
                    os.remove(pw_path)
                except OSError:
                    pass

    def check_binary(self):
        if not os.path.exists(self.gpg_bin) and not shutil.which(self.gpg_bin):
            if not self.has_rsop():
                return False, f"Binary not found: {self.gpg_bin}"
            return True, "rPGP (rsop) RFC 9980 Full PQC backend ready (GnuPG not found)."
        try:
            res = subprocess.run(
                [self.gpg_bin, "--version"],
                capture_output=True,
                text=True,
                env=self.env,
            )
            gpg_msg = (
                "GnuPG (Kyber + RFC 9980 mlk)"
                if "Kyber" in res.stdout
                else "GnuPG (no Kyber)"
            )
            if self.has_rsop():
                return True, f"{gpg_msg} + rPGP (rsop RFC 9980 Full PQC Hybrid) ready."
            return True, f"{gpg_msg} ready."
        except Exception as e:
            return False, str(e)

    def run(self, args, input_data=None):
        cmd = [self.gpg_bin, "--allow-9980"] + args
        try:
            res = subprocess.run(
                cmd,
                input=input_data,
                capture_output=True,
                text=True,
                env=self.env,
            )
            return res
        except Exception as e:
            return None

    def _get_rsop_keys(self, secret=False):
        keys = []
        if not os.path.isdir(self.rsop_dir):
            return keys
        for pub_path in self._rsop_pub_paths():
            fpr = os.path.basename(pub_path)[: -len(".pub.asc")]
            sec_path = os.path.join(self.rsop_dir, f"{fpr}.sec.asc")
            has_sec = os.path.exists(sec_path)
            if secret and not has_sec:
                continue
            try:
                with open(pub_path, "r", encoding="utf-8") as f:
                    info = parse_openpgp_cert(f.read())
            except Exception:
                info = None
            if not info:
                continue
            info["type"] = "Secret" if secret or has_sec else "Public"
            info["backend"] = "rsop"
            keys.append(info)
        return keys

    def get_keys(self, secret=False):
        keys = self._get_rsop_keys(secret=secret)

        flag = "-K" if secret else "-k"
        res = self.run([flag, "--with-colons"])
        if not res or res.returncode != 0:
            return keys

        current_key = {}

        for line in res.stdout.splitlines():
            parts = line.split(":")
            rec_type = parts[0]

            if rec_type in ("pub", "sec"):
                if current_key:
                    keys.append(current_key)

                created = ""
                if len(parts) > 5 and parts[5]:
                    try:
                        created = datetime.datetime.fromtimestamp(
                            int(parts[5])
                        ).strftime("%Y-%m-%d")
                    except Exception:
                        pass

                expires = "Never"
                if len(parts) > 6 and parts[6]:
                    try:
                        expires = datetime.datetime.fromtimestamp(
                            int(parts[6])
                        ).strftime("%Y-%m-%d")
                    except Exception:
                        pass

                algo_field = parts[16] if len(parts) > 16 and parts[16] else ""
                if not algo_field and len(parts) > 3 and parts[3].isdigit():
                    algo_field = OPENPGP_ALGO_NAMES.get(int(parts[3]), parts[3])

                current_key = {
                    "type": "Secret" if rec_type == "sec" else "Public",
                    "fpr": "",
                    "uids": [],
                    "created": created,
                    "expires": expires,
                    "subkeys": [],
                    "algo": f"GnuPG: {algo_field}" if algo_field else "GnuPG",
                    "backend": "gpg",
                }
            elif rec_type == "sub" and current_key:
                sub_algo = parts[16] if len(parts) > 16 and parts[16] else ""
                if sub_algo:
                    current_key["subkeys"].append(sub_algo)
                    if sub_algo not in current_key["algo"]:
                        current_key["algo"] = f"{current_key['algo']} / {sub_algo}"
            elif rec_type == "fpr" and current_key:
                if not current_key["fpr"]:
                    current_key["fpr"] = parts[9]
            elif rec_type == "uid" and current_key:
                current_key["uids"].append(parts[9])

        if current_key:
            keys.append(current_key)
        return keys

    def generate_key(self, name, email, passphrase, expire="2y", algo="kyber"):
        user_id = f"{name} <{email}>"
        parsed_exp = parse_expire_spec(expire)
        if parsed_exp is None:
            return False, f"Invalid expiration value: {expire}"
        gpg_expire, expire_secs = parsed_exp

        if algo.startswith("Full PQC Hybrid") or algo == "rfc9980":
            if self.has_rpgp_keygen():
                pw_path = None
                try:
                    cmd = [
                        self.rpgp_keygen_bin,
                        "--expire-seconds",
                        str(expire_secs),
                    ]
                    if passphrase:
                        fd, pw_path = tempfile.mkstemp(prefix="pqtool_pw_")
                        os.chmod(pw_path, 0o600)
                        with os.fdopen(fd, "w", encoding="utf-8") as f:
                            f.write(passphrase)
                        cmd.extend(["--with-key-password", pw_path])
                    cmd.append(user_id)
                    res_sec = subprocess.run(
                        cmd, capture_output=True, text=True, env=self.env
                    )
                finally:
                    if pw_path and os.path.exists(pw_path):
                        try:
                            os.remove(pw_path)
                        except OSError:
                            pass
                if res_sec.returncode != 0:
                    return False, res_sec.stderr or "rpgp-keygen failed."
            else:
                if expire_secs != 0:
                    return False, "rpgp-keygen binary not found; cannot set expiration on rPGP key."
                res_sec = self._rsop_run(
                    ["generate-key", "--profile", "rfc9980", user_id],
                    password=passphrase or None,
                )
                if res_sec.returncode != 0:
                    return False, res_sec.stderr or "rsop generate-key failed."

            sec_armored = res_sec.stdout
            res_pub = self._rsop_run(["extract-cert"], input_bytes=sec_armored)
            if res_pub.returncode != 0:
                return False, res_pub.stderr or "rsop extract-cert failed."
            pub_armored = res_pub.stdout
            info = parse_openpgp_cert(pub_armored)
            if not info:
                return False, "Could not parse generated RFC 9980 certificate."
            fpr = info["fpr"]
            self.ensure_home()
            sec_path = os.path.join(self.rsop_dir, f"{fpr}.sec.asc")
            pub_path = os.path.join(self.rsop_dir, f"{fpr}.pub.asc")
            fd = os.open(sec_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(sec_armored)
            with open(pub_path, "w", encoding="utf-8") as f:
                f.write(pub_armored)
            return True, fpr

        if algo.startswith("mlk768") or algo == "mlk768":
            primary_algo = "ietf27"
            subkey_algo = "mlk768"
        elif algo.startswith("mlk1024") or algo == "mlk1024":
            primary_algo = "ietf27"
            subkey_algo = "mlk1024"
        elif algo == "EdDSA + ECDH":
            primary_algo = "ed25519"
            subkey_algo = "cv25519"
        else:
            primary_algo = "ed25519"
            subkey_algo = algo

        # 1. Primary key (ietf27 Ed25519 v6 for RFC 9980, or ed25519 for LibrePGP/legacy)
        args = [
            "--status-fd",
            "1",
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            passphrase,
            "--quick-gen-key",
            user_id,
            primary_algo,
            "default",
            gpg_expire,
        ]
        res = self.run(args)
        if not res or res.returncode != 0:
            return False, res.stderr if res else "Failed to execute gpg"

        # 2. Get Fingerprint from KEY_CREATED status line, falling back to key listing
        fpr = None
        for line in res.stdout.splitlines():
            if line.startswith("[GNUPG:] KEY_CREATED "):
                parts = line.split()
                if len(parts) >= 4:
                    fpr = parts[-1]
                    break

        if not fpr:
            keys = self.get_keys(secret=False)
            for k in keys:
                if k.get("backend") == "gpg":
                    for uid in k["uids"]:
                        if user_id in uid:
                            fpr = k["fpr"]

        if not fpr:
            return False, "Could not retrieve fingerprint of generated key."

        # 3. Add PQ / ECDH encryption subkey
        args = [
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            passphrase,
            "--quick-add-key",
            fpr,
            subkey_algo,
            "encr",
            gpg_expire,
        ]
        res = self.run(args)
        if not res or res.returncode != 0:
            return False, res.stderr if res else "Failed to execute gpg"

        return True, fpr

    def encrypt_text(self, text, recipients):
        rsop_recs = [r for r in recipients if self.is_rsop_key(r)]
        if rsop_recs:
            if len(rsop_recs) != len(recipients):
                return SimpleResult(
                    1,
                    "",
                    "Cannot mix rPGP (RFC 9980) and GnuPG recipients in the same message.",
                )
            cert_paths = [
                os.path.join(self.rsop_dir, f"{r}.pub.asc") for r in rsop_recs
            ]
            return self._rsop_run(
                ["encrypt", "--as", "text"] + cert_paths, input_bytes=text
            )

        args = ["-e", "-a"]
        for r in recipients:
            args.extend(["-r", r])
        res = self.run(args, input_data=text)
        return res

    def decrypt_text(self, text, passphrase=""):
        args = ["-d", "--pinentry-mode", "loopback", "--passphrase-fd", "0"]
        input_data = f"{passphrase}\n{text}"
        res_gpg = self.run(args, input_data=input_data)
        if res_gpg and res_gpg.returncode == 0:
            return res_gpg

        sec_paths = self._rsop_sec_paths()
        if sec_paths and self.has_rsop():
            res_rsop = self._rsop_run(
                ["decrypt"] + sec_paths,
                input_bytes=text,
                password=passphrase or None,
            )
            if res_rsop.returncode == 0:
                return res_rsop
            if res_gpg and ("No secret key" in res_gpg.stderr or "Unusable secret key" in res_gpg.stderr):
                return res_rsop

        return res_gpg if res_gpg is not None else SimpleResult(1, "", "Decryption failed.")

    def sign_text(self, text, signer, passphrase=""):
        if self.is_rsop_key(signer):
            sec_path = os.path.join(self.rsop_dir, f"{signer}.sec.asc")
            if not os.path.exists(sec_path):
                return SimpleResult(1, "", f"Secret key not found for {signer}.")
            return self._rsop_run(
                ["inline-sign", "--as", "clearsigned", sec_path],
                input_bytes=text,
                password=passphrase or None,
            )

        args = [
            "--clearsign",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "-u",
            signer,
        ]
        input_data = f"{passphrase}\n{text}"
        res = self.run(args, input_data=input_data)
        return res

    def verify_text(self, text):
        res_gpg = self.run(["--verify"], input_data=text)
        if res_gpg and res_gpg.returncode == 0:
            return res_gpg

        pub_paths = self._rsop_pub_paths()
        if pub_paths and self.has_rsop():
            with tempfile.TemporaryDirectory(prefix="pqtool_vfy_") as td:
                vfy_path = os.path.join(td, "vfy.txt")
                res_rsop = self._rsop_run(
                    ["inline-verify", "--verifications-out", vfy_path] + pub_paths,
                    input_bytes=text,
                )
                if res_rsop.returncode == 0:
                    vfy_info = ""
                    if os.path.exists(vfy_path):
                        with open(vfy_path, "r", encoding="utf-8") as f:
                            vfy_info = f.read().strip()
                    return SimpleResult(
                        0,
                        res_rsop.stdout,
                        f"Valid rPGP (RFC 9980) signature:\n{vfy_info}",
                    )

        return res_gpg if res_gpg is not None else SimpleResult(1, "", "Verification failed.")

    def import_key(self, text):
        info = parse_openpgp_cert(text)
        if info and info["pub_algo"] in (30, 31, 32, 33, 34):
            self.ensure_home()
            fpr = info["fpr"]
            is_secret = "BEGIN PGP PRIVATE KEY BLOCK" in text or info.get("has_secret")
            if is_secret:
                res_pub = self._rsop_run(["extract-cert"], input_bytes=text)
                if res_pub.returncode != 0:
                    return SimpleResult(1, "", res_pub.stderr or "Invalid rPGP secret key.")
                pub_armored = res_pub.stdout
                sec_path = os.path.join(self.rsop_dir, f"{fpr}.sec.asc")
                fd = os.open(sec_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(text.strip() + "\n")
            else:
                pub_armored = text.strip() + "\n"
            pub_path = os.path.join(self.rsop_dir, f"{fpr}.pub.asc")
            with open(pub_path, "w", encoding="utf-8") as f:
                f.write(pub_armored)
            uids = ", ".join(info["uids"]) or "<No UID>"
            kind = "secret + public" if is_secret else "public"
            return SimpleResult(
                0, "", f"Imported rPGP RFC 9980 {kind} key:\n{fpr}\n{uids}"
            )

        res = self.run(["--import"], input_data=text)
        return res

    def export_key(self, fpr, secret=False, passphrase=""):
        if self.is_rsop_key(fpr):
            if secret:
                sec_path = os.path.join(self.rsop_dir, f"{fpr}.sec.asc")
                if not os.path.exists(sec_path):
                    return SimpleResult(1, "", f"No secret key stored for {fpr}.")
                # Verify passphrase before exporting secret key
                check = self._rsop_run(
                    ["inline-sign", sec_path],
                    input_bytes="verify-passphrase",
                    password=passphrase or None,
                )
                if check.returncode != 0:
                    return SimpleResult(
                        1, "", check.stderr or "Incorrect passphrase for rPGP secret key."
                    )
                with open(sec_path, "r", encoding="utf-8") as f:
                    return SimpleResult(0, f.read(), "")
            pub_path = os.path.join(self.rsop_dir, f"{fpr}.pub.asc")
            with open(pub_path, "r", encoding="utf-8") as f:
                return SimpleResult(0, f.read(), "")

        args = ["--armor"]
        input_data = None
        if secret:
            args.extend(
                [
                    "--batch",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--export-secret-keys",
                ]
            )
            # GnuPG expects the passphrase on standard input to be terminated with a newline
            input_data = f"{passphrase}\n"
        else:
            args.append("--export")
        args.append(fpr)
        res = self.run(args, input_data=input_data)
        return res

    def delete_key(self, fpr):
        if self.is_rsop_key(fpr):
            sec_path = os.path.join(self.rsop_dir, f"{fpr}.sec.asc")
            pub_path = os.path.join(self.rsop_dir, f"{fpr}.pub.asc")
            if os.path.exists(sec_path):
                os.remove(sec_path)
            if os.path.exists(pub_path):
                os.remove(pub_path)
            return SimpleResult(0, "", ""), SimpleResult(0, "", "")

        args_sec = ["--batch", "--yes", "--delete-secret-keys", fpr]
        res_sec = self.run(args_sec)

        args_pub = ["--batch", "--yes", "--delete-keys", fpr]
        res_pub = self.run(args_pub)

        return res_sec, res_pub

    def encrypt_file(self, src_path, dst_path, recipient):
        if self.is_rsop_key(recipient):
            pub_path = os.path.join(self.rsop_dir, f"{recipient}.pub.asc")
            with open(src_path, "rb") as f:
                data = f.read()
            res = self._rsop_run(
                ["encrypt", "--no-armor", pub_path],
                input_bytes=data,
                text_mode=False,
            )
            if res.returncode == 0:
                with open(dst_path, "wb") as f:
                    f.write(res.stdout)
                return SimpleResult(0, "", "Encrypted via rPGP (RFC 9980).")
            err = res.stderr.decode("utf-8", errors="replace") if isinstance(res.stderr, bytes) else res.stderr
            return SimpleResult(res.returncode, "", err)

        cmd = [self.gpg_bin, "--allow-9980", "--yes", "-e", "-r", recipient, "-o", dst_path, src_path]
        return subprocess.run(cmd, capture_output=True, text=True, env=self.env)

    def decrypt_file(self, src_path, dst_path, passphrase=""):
        cmd = [
            self.gpg_bin,
            "--allow-9980",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "-d",
            "-o",
            dst_path,
            src_path,
        ]
        res_gpg = subprocess.run(
            cmd, input=f"{passphrase}\n", capture_output=True, text=True, env=self.env
        )
        if res_gpg.returncode == 0:
            return res_gpg

        sec_paths = self._rsop_sec_paths()
        if sec_paths and self.has_rsop():
            with open(src_path, "rb") as f:
                data = f.read()
            res_rsop = self._rsop_run(
                ["decrypt"] + sec_paths,
                input_bytes=data,
                password=passphrase or None,
                text_mode=False,
            )
            if res_rsop.returncode == 0:
                with open(dst_path, "wb") as f:
                    f.write(res_rsop.stdout)
                return SimpleResult(0, "", "Decrypted via rPGP (RFC 9980).")
            err = res_rsop.stderr.decode("utf-8", errors="replace") if isinstance(res_rsop.stderr, bytes) else res_rsop.stderr
            if "No secret key" in res_gpg.stderr or "Unusable secret key" in res_gpg.stderr:
                return SimpleResult(res_rsop.returncode, "", err)

        return res_gpg

    def sign_file(self, src_path, dst_path, signer, passphrase=""):
        if self.is_rsop_key(signer):
            sec_path = os.path.join(self.rsop_dir, f"{signer}.sec.asc")
            if not os.path.exists(sec_path):
                return SimpleResult(1, "", f"Secret key not found for {signer}.")
            with open(src_path, "rb") as f:
                data = f.read()
            res = self._rsop_run(
                ["inline-sign", "--no-armor", sec_path],
                input_bytes=data,
                password=passphrase or None,
                text_mode=False,
            )
            if res.returncode == 0:
                with open(dst_path, "wb") as f:
                    f.write(res.stdout)
                return SimpleResult(0, "", "Signed via rPGP (RFC 9980 ML-DSA-65+Ed25519).")
            err = res.stderr.decode("utf-8", errors="replace") if isinstance(res.stderr, bytes) else res.stderr
            return SimpleResult(res.returncode, "", err)

        cmd = [
            self.gpg_bin,
            "--allow-9980",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "-u",
            signer,
            "-s",
            "-o",
            dst_path,
            src_path,
        ]
        return subprocess.run(
            cmd, input=f"{passphrase}\n", capture_output=True, text=True, env=self.env
        )

    def verify_file(self, src_path):
        cmd = [self.gpg_bin, "--allow-9980", "--verify", src_path]
        res_gpg = subprocess.run(cmd, capture_output=True, text=True, env=self.env)
        if res_gpg.returncode == 0:
            return res_gpg

        pub_paths = self._rsop_pub_paths()
        if pub_paths and self.has_rsop():
            with tempfile.TemporaryDirectory(prefix="pqtool_fvfy_") as td:
                vfy_path = os.path.join(td, "vfy.txt")
                with open(src_path, "rb") as f:
                    data = f.read()
                res_rsop = self._rsop_run(
                    ["inline-verify", "--verifications-out", vfy_path] + pub_paths,
                    input_bytes=data,
                    text_mode=False,
                )
                if res_rsop.returncode == 0:
                    vfy_info = ""
                    if os.path.exists(vfy_path):
                        with open(vfy_path, "r", encoding="utf-8") as f:
                            vfy_info = f.read().strip()
                    return SimpleResult(
                        0, "", f"Valid rPGP (RFC 9980) signature:\n{vfy_info}"
                    )

        return res_gpg


class KeyGenDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Generate PQ Key")
        self.setModal(True)
        self.resize(400, 300)
        self.setup_ui()

    def setup_ui(self):
        layout = QFormLayout()
        self.name_edit = QLineEdit()
        layout.addRow("Name:", self.name_edit)

        self.email_edit = QLineEdit()
        layout.addRow("Email:", self.email_edit)

        self.expire_combo = QComboBox()
        self.expire_combo.addItems(
            ["Non Expiry", "3 Months", "6 Months", "1 Year", "2 Years", "Custom..."]
        )
        self.expire_combo.setCurrentText("3 Months")
        self.expire_combo.currentTextChanged.connect(self._on_expire_changed)
        layout.addRow("Expiration:", self.expire_combo)

        self.expire_custom_edit = QLineEdit()
        self.expire_custom_edit.setPlaceholderText("e.g. 90d, 3m, 1y, or 0 for Non Expiry")
        self.expire_custom_edit.setVisible(False)
        layout.addRow("Custom Expiry:", self.expire_custom_edit)

        self.algo_combo = QComboBox()
        self.algo_combo.addItems(
            [
                "Full PQC Hybrid (RFC 9980 / rPGP: ML-DSA-65+Ed25519 + ML-KEM-768+X25519)",
                "mlk768 (GnuPG RFC 9980: Ed25519 v6 + ML-KEM-768+X25519)",
                "mlk1024 (GnuPG RFC 9980: Ed25519 v6 + ML-KEM-1024+X448)",
                "kyber",
                "kyber768",
                "kyber1024",
                "EdDSA + ECDH",
            ]
        )
        layout.addRow("Algorithm:", self.algo_combo)

        self.pass_edit = QLineEdit()
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addRow("Passphrase:", self.pass_edit)

        self.confirm_pass_edit = QLineEdit()
        self.confirm_pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addRow("Confirm Passphrase:", self.confirm_pass_edit)

        btn_box = QHBoxLayout()
        self.ok_btn = QPushButton("Generate")
        self.ok_btn.clicked.connect(self.validate_and_accept)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.reject)

        btn_box.addWidget(self.ok_btn)
        btn_box.addWidget(self.cancel_btn)
        layout.addRow(btn_box)
        self.setLayout(layout)

    def _on_expire_changed(self, text):
        self.expire_custom_edit.setVisible(text == "Custom...")

    def _selected_expire(self):
        sel = self.expire_combo.currentText()
        if sel == "Custom...":
            return self.expire_custom_edit.text().strip()
        return sel

    def validate_and_accept(self):
        if self.pass_edit.text() != self.confirm_pass_edit.text():
            QMessageBox.warning(self, "Error", "Passphrases do not match.")
            return
        if parse_expire_spec(self._selected_expire()) is None:
            QMessageBox.warning(
                self,
                "Error",
                "Invalid expiration format. Use e.g. 90d, 3m, 1y, or 0 for Non Expiry.",
            )
            return
        self.accept()

    def get_data(self):
        return (
            self.name_edit.text().strip(),
            self.email_edit.text().strip(),
            self.pass_edit.text(),
            self._selected_expire(),
            self.algo_combo.currentText(),
        )


class KeySelectionDialog(QDialog):
    def __init__(self, keys, parent=None, multi=False):
        super().__init__(parent)
        self.setWindowTitle("Select Key")
        self.keys = keys
        self.multi = multi
        self.selected_fprs = []
        self.resize(600, 400)
        self.setup_ui()

    def setup_ui(self):
        layout = QVBoxLayout()
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["User ID", "Algorithm", "Fingerprint", "Created"])
        self.tree.setSelectionMode(
            QTreeWidget.SelectionMode.ExtendedSelection
            if self.multi
            else QTreeWidget.SelectionMode.SingleSelection
        )

        for k in self.keys:
            uid = k["uids"][0] if k["uids"] else "<No UID>"
            item = QTreeWidgetItem([uid, k.get("algo", ""), k["fpr"], k["created"]])
            item.setData(0, Qt.ItemDataRole.UserRole, k["fpr"])
            self.tree.addTopLevelItem(item)

        layout.addWidget(self.tree)

        btns = QHBoxLayout()
        ok_btn = QPushButton("Select")
        ok_btn.clicked.connect(self.accept_selection)
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        btns.addWidget(ok_btn)
        btns.addWidget(cancel_btn)
        layout.addLayout(btns)
        self.setLayout(layout)

    def accept_selection(self):
        items = self.tree.selectedItems()
        if not items:
            return
        self.selected_fprs = [item.data(0, Qt.ItemDataRole.UserRole) for item in items]
        self.accept()


class PQToolWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.gpg = GPGHandler()
        self.init_ui()
        self.check_env()

    def check_env(self):
        ok, msg = self.gpg.check_binary()
        if not ok:
            QMessageBox.critical(self, "GPG Error", msg)
        else:
            self.statusBar().showMessage(msg)

    def init_ui(self):
        self.setWindowTitle("PQ-Tool")
        self.resize(900, 700)

        # Style
        self.apply_dark_theme()

        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        layout = QVBoxLayout(main_widget)

        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        self.setup_keys_tab()
        self.setup_messages_tab()
        self.setup_files_tab()

    def apply_dark_theme(self):
        palette = QPalette()
        palette.setColor(QPalette.ColorRole.Window, QColor(53, 53, 53))
        palette.setColor(QPalette.ColorRole.WindowText, Qt.GlobalColor.white)
        palette.setColor(QPalette.ColorRole.Base, QColor(25, 25, 25))
        palette.setColor(QPalette.ColorRole.AlternateBase, QColor(53, 53, 53))
        palette.setColor(QPalette.ColorRole.ToolTipBase, Qt.GlobalColor.white)
        palette.setColor(QPalette.ColorRole.ToolTipText, Qt.GlobalColor.white)
        palette.setColor(QPalette.ColorRole.Text, Qt.GlobalColor.white)
        palette.setColor(QPalette.ColorRole.Button, QColor(53, 53, 53))
        palette.setColor(QPalette.ColorRole.ButtonText, Qt.GlobalColor.white)
        palette.setColor(QPalette.ColorRole.BrightText, Qt.GlobalColor.red)
        palette.setColor(QPalette.ColorRole.Link, QColor(42, 130, 218))
        palette.setColor(QPalette.ColorRole.Highlight, QColor(42, 130, 218))
        palette.setColor(QPalette.ColorRole.HighlightedText, Qt.GlobalColor.black)
        QApplication.instance().setPalette(palette)

    # --- Keys Tab ---
    def setup_keys_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.keys_tree = QTreeWidget()
        self.keys_tree.setHeaderLabels(
            ["Type", "User ID", "Algorithm", "Fingerprint", "Created", "Expires"]
        )
        layout.addWidget(self.keys_tree)

        btn_layout = QHBoxLayout()
        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.refresh_keys)
        gen_btn = QPushButton("Generate Key")
        gen_btn.clicked.connect(self.generate_key)
        import_btn = QPushButton("Import")
        import_btn.clicked.connect(self.import_key_dialog)
        export_pub_btn = QPushButton("Export Public")
        export_pub_btn.clicked.connect(lambda: self.export_key(secret=False))
        export_sec_btn = QPushButton("Export Secret")
        export_sec_btn.clicked.connect(lambda: self.export_key(secret=True))
        delete_btn = QPushButton("Delete Key")
        delete_btn.clicked.connect(self.delete_key)

        btn_layout.addWidget(refresh_btn)
        btn_layout.addWidget(gen_btn)
        btn_layout.addWidget(import_btn)
        btn_layout.addWidget(export_pub_btn)
        btn_layout.addWidget(export_sec_btn)
        btn_layout.addWidget(delete_btn)

        layout.addLayout(btn_layout)
        self.tabs.addTab(tab, "Keys")
        self.refresh_keys()

    def refresh_keys(self):
        self.keys_tree.clear()
        # Combine public and secret keys logic roughly
        pub_keys = self.gpg.get_keys(secret=False)
        sec_keys = self.gpg.get_keys(secret=True)
        sec_fprs = {k["fpr"] for k in sec_keys}

        for k in pub_keys:
            k_type = "Secret" if k["fpr"] in sec_fprs else "Public"
            uid = k["uids"][0] if k["uids"] else "<No UID>"
            item = QTreeWidgetItem(
                [k_type, uid, k.get("algo", ""), k["fpr"], k["created"], k["expires"]]
            )
            item.setData(0, Qt.ItemDataRole.UserRole, k["fpr"])
            self.keys_tree.addTopLevelItem(item)

    def generate_key(self):
        dlg = KeyGenDialog(self)
        if dlg.exec():
            name, email, passphrase, expire, algo = dlg.get_data()
            if not name or not email:
                QMessageBox.warning(self, "Error", "Name and Email are required.")
                return

            self.statusBar().showMessage("Generating key... please wait.")
            QApplication.processEvents()

            success, msg = self.gpg.generate_key(name, email, passphrase, expire, algo)
            if success:
                QMessageBox.information(
                    self, "Success", f"Key generated!\nFingerprint: {msg}"
                )
                self.refresh_keys()
            else:
                QMessageBox.critical(self, "Error", f"Key generation failed:\n{msg}")
            self.statusBar().clearMessage()

    def import_key_dialog(self):
        # Dialog to paste key block
        dlg = QDialog(self)
        dlg.setWindowTitle("Import Key")
        dlg.resize(500, 400)
        l = QVBoxLayout(dlg)
        txt = QTextEdit()
        l.addWidget(txt)
        btn = QPushButton("Import")
        l.addWidget(btn)

        def do_import():
            content = txt.toPlainText().strip()
            if not content:
                return
            res = self.gpg.import_key(content)
            if res.returncode == 0:
                QMessageBox.information(
                    self, "Success", f"Import output:\n{res.stderr}"
                )
                dlg.accept()
                self.refresh_keys()
            else:
                QMessageBox.critical(self, "Error", f"Import failed:\n{res.stderr}")

        btn.clicked.connect(do_import)
        dlg.exec()

    def export_key(self, secret=False):
        item = self.keys_tree.currentItem()
        if not item:
            return
        fpr = item.data(0, Qt.ItemDataRole.UserRole)

        passphrase = ""
        if secret:
            passphrase, ok = QInputDialog.getText(
                self,
                "Passphrase",
                "Enter passphrase for secret key:",
                QLineEdit.EchoMode.Password,
            )
            if not ok:
                return

        res = self.gpg.export_key(fpr, secret, passphrase)

        if res.returncode == 0:
            dlg = QDialog(self)
            dlg.setWindowTitle("Export Key")
            dlg.resize(600, 500)
            l = QVBoxLayout(dlg)
            txt = QTextEdit()
            txt.setPlainText(res.stdout)
            txt.setReadOnly(True)
            l.addWidget(txt)

            copy_btn = QPushButton("Copy to Clipboard")
            copy_btn.clicked.connect(
                lambda: QApplication.clipboard().setText(txt.toPlainText())
            )
            l.addWidget(copy_btn)
            dlg.exec()
        else:
            QMessageBox.critical(self, "Error", f"Export failed:\n{res.stderr}")

    def delete_key(self):
        item = self.keys_tree.currentItem()
        if not item:
            return
        fpr = item.data(0, Qt.ItemDataRole.UserRole)

        reply = QMessageBox.question(
            self,
            "Delete Key",
            f"Are you sure you want to delete the key {fpr}?\nThis will delete both secret and public keys if they exist.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )

        if reply == QMessageBox.StandardButton.Yes:
            res_sec, res_pub = self.gpg.delete_key(fpr)

            if (
                res_sec.returncode != 0
                and "No secret key" not in res_sec.stderr
                and "Not found" not in res_sec.stderr
            ):
                self.log_file(f"Secret key delete output: {res_sec.stderr}")

            if res_pub.returncode != 0:
                QMessageBox.critical(
                    self, "Error", f"Failed to delete public key:\n{res_pub.stderr}"
                )
            else:
                QMessageBox.information(self, "Success", "Key deleted successfully.")
                self.refresh_keys()

    # --- Messages Tab ---
    def setup_messages_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        controls = QHBoxLayout()
        self.msg_recipient_edit = QLineEdit()
        self.msg_recipient_edit.setPlaceholderText(
            "Recipient Fingerprint (for Encrypt)"
        )
        sel_rec_btn = QPushButton("Select")
        sel_rec_btn.clicked.connect(
            lambda: self.select_key_into(self.msg_recipient_edit, secret=False)
        )

        self.msg_signer_edit = QLineEdit()
        self.msg_signer_edit.setPlaceholderText("Signer Fingerprint (for Sign)")
        sel_sig_btn = QPushButton("Select")
        sel_sig_btn.clicked.connect(
            lambda: self.select_key_into(self.msg_signer_edit, secret=True)
        )

        controls.addWidget(QLabel("Recipient:"))
        controls.addWidget(self.msg_recipient_edit)
        controls.addWidget(sel_rec_btn)
        controls.addSpacing(20)
        controls.addWidget(QLabel("Signer:"))
        controls.addWidget(self.msg_signer_edit)
        controls.addWidget(sel_sig_btn)

        layout.addLayout(controls)

        self.msg_text = QTextEdit()
        layout.addWidget(self.msg_text)

        actions = QHBoxLayout()
        enc_btn = QPushButton("Encrypt")
        enc_btn.clicked.connect(self.msg_encrypt)
        dec_btn = QPushButton("Decrypt")
        dec_btn.clicked.connect(self.msg_decrypt)
        sign_btn = QPushButton("Sign")
        sign_btn.clicked.connect(self.msg_sign)
        verify_btn = QPushButton("Verify")
        verify_btn.clicked.connect(self.msg_verify)

        paste_btn = QPushButton("Paste")
        paste_btn.clicked.connect(
            lambda: self.msg_text.insertPlainText(QApplication.clipboard().text())
        )
        copy_btn = QPushButton("Copy")
        copy_btn.clicked.connect(
            lambda: QApplication.clipboard().setText(self.msg_text.toPlainText())
        )

        actions.addWidget(enc_btn)
        actions.addWidget(dec_btn)
        actions.addWidget(sign_btn)
        actions.addWidget(verify_btn)
        actions.addStretch()
        actions.addWidget(paste_btn)
        actions.addWidget(copy_btn)

        layout.addLayout(actions)
        self.tabs.addTab(tab, "Messages")

    def select_key_into(self, line_edit, secret=False):
        keys = self.gpg.get_keys(secret)
        dlg = KeySelectionDialog(keys, self)
        if dlg.exec():
            if dlg.selected_fprs:
                line_edit.setText(dlg.selected_fprs[0])

    def msg_encrypt(self):
        recipient = self.msg_recipient_edit.text().strip()
        if not recipient:
            QMessageBox.warning(self, "Error", "Recipient required.")
            return
        text = self.msg_text.toPlainText()
        res = self.gpg.encrypt_text(text, [recipient])
        if res.returncode == 0:
            self.msg_text.setPlainText(res.stdout)
        else:
            QMessageBox.critical(self, "Error", res.stderr)

    def msg_decrypt(self):
        text = self.msg_text.toPlainText()
        passphrase, ok = QInputDialog.getText(
            self,
            "Passphrase",
            "Enter passphrase to decrypt message:",
            QLineEdit.EchoMode.Password,
        )
        if not ok:
            return

        res = self.gpg.decrypt_text(text, passphrase)
        if res.returncode == 0:
            self.msg_text.setPlainText(res.stdout)
            QMessageBox.information(self, "Info", "Decryption successful.")
        else:
            QMessageBox.critical(self, "Error", res.stderr)

    def msg_sign(self):
        signer = self.msg_signer_edit.text().strip()
        if not signer:
            QMessageBox.warning(self, "Error", "Signer required.")
            return
        text = self.msg_text.toPlainText()
        passphrase, ok = QInputDialog.getText(
            self,
            "Passphrase",
            "Enter passphrase to sign message:",
            QLineEdit.EchoMode.Password,
        )
        if not ok:
            return

        res = self.gpg.sign_text(text, signer, passphrase)
        if res.returncode == 0:
            self.msg_text.setPlainText(res.stdout)
        else:
            QMessageBox.critical(self, "Error", res.stderr)

    def msg_verify(self):
        text = self.msg_text.toPlainText()
        res = self.gpg.verify_text(text)
        if res.returncode == 0:
            QMessageBox.information(self, "Valid Signature", res.stderr)
        else:
            QMessageBox.warning(self, "Verification Failed", res.stderr)

    # --- Files Tab ---
    def setup_files_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        # File Selection
        f_layout = QHBoxLayout()
        self.file_path_edit = QLineEdit()
        self.file_path_edit.setPlaceholderText("Select File...")
        browse_btn = QPushButton("Browse")
        browse_btn.clicked.connect(self.browse_file)
        f_layout.addWidget(self.file_path_edit)
        f_layout.addWidget(browse_btn)
        layout.addLayout(f_layout)

        # Key Selection
        k_layout = QHBoxLayout()
        self.file_key_edit = QLineEdit()
        self.file_key_edit.setPlaceholderText("Recipient/Signer Fingerprint")
        sel_key_btn = QPushButton("Select Key")
        # Logic is tricky here, as we need either pub or sec depending on action.
        # Let's default to public for encryption, and user can manually paste if needed or we add 2 buttons.
        sel_key_btn.clicked.connect(self.select_file_key)

        k_layout.addWidget(self.file_key_edit)
        k_layout.addWidget(sel_key_btn)
        layout.addLayout(k_layout)

        # Actions
        a_layout = QHBoxLayout()
        enc_btn = QPushButton("Encrypt File")
        enc_btn.clicked.connect(self.file_encrypt)
        dec_btn = QPushButton("Decrypt File")
        dec_btn.clicked.connect(self.file_decrypt)
        sign_btn = QPushButton("Sign File")
        sign_btn.clicked.connect(self.file_sign)
        verify_btn = QPushButton("Verify File")
        verify_btn.clicked.connect(self.file_verify)

        a_layout.addWidget(enc_btn)
        a_layout.addWidget(dec_btn)
        a_layout.addWidget(sign_btn)
        a_layout.addWidget(verify_btn)
        layout.addLayout(a_layout)

        # Log
        layout.addWidget(QLabel("Output Log:"))
        self.file_log = QTextEdit()
        self.file_log.setReadOnly(True)
        layout.addWidget(self.file_log)

        self.tabs.addTab(tab, "Files")

    def browse_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select File")
        if path:
            self.file_path_edit.setText(path)

    def select_file_key(self):
        # Allow selecting from ALL keys (pub/sec)
        keys = self.gpg.get_keys(secret=False)  # Get all public keys
        # For simplicity, just listing public keys, as secret keys usually have corresponding public keys.
        dlg = KeySelectionDialog(keys, self)
        if dlg.exec():
            if dlg.selected_fprs:
                self.file_key_edit.setText(dlg.selected_fprs[0])

    def file_encrypt(self):
        path = self.file_path_edit.text()
        recipient = self.file_key_edit.text().strip()
        if not path or not os.path.exists(path):
            self.log_file("Invalid file path.")
            return
        if not recipient:
            self.log_file("Recipient required for encryption.")
            return

        output = path + ".gpg"
        self.run_file_op(
            lambda: self.gpg.encrypt_file(path, output, recipient),
            f"Encrypted {path} -> {output}",
        )

    def file_decrypt(self):
        path = self.file_path_edit.text()
        if not path or not os.path.exists(path):
            self.log_file("Invalid file path.")
            return

        # strip .gpg or .pgp or .asc
        base, ext = os.path.splitext(path)
        output = base if ext in [".gpg", ".pgp", ".asc"] else path + ".dec"

        passphrase, ok = QInputDialog.getText(
            self,
            "Passphrase",
            "Enter passphrase to decrypt file:",
            QLineEdit.EchoMode.Password,
        )
        if not ok:
            return

        self.run_file_op(
            lambda: self.gpg.decrypt_file(path, output, passphrase),
            f"Decrypted {path} -> {output}",
        )

    def file_sign(self):
        path = self.file_path_edit.text()
        signer = self.file_key_edit.text().strip()
        if not path or not os.path.exists(path):
            self.log_file("Invalid file path.")
            return
        if not signer:
            self.log_file("Signer fingerprint required.")
            return

        passphrase, ok = QInputDialog.getText(
            self,
            "Passphrase",
            "Enter passphrase to sign file:",
            QLineEdit.EchoMode.Password,
        )
        if not ok:
            return

        output = path + ".sig"
        self.run_file_op(
            lambda: self.gpg.sign_file(path, output, signer, passphrase),
            f"Signed {path} -> {output}",
        )

    def file_verify(self):
        path = self.file_path_edit.text()
        if not path or not os.path.exists(path):
            self.log_file("Invalid file path.")
            return

        self.run_file_op(
            lambda: self.gpg.verify_file(path),
            f"Verified {path}",
        )

    def run_file_op(self, op, success_msg):
        try:
            res = op()
            if res.returncode == 0:
                self.log_file(success_msg)
                if res.stderr:
                    self.log_file(res.stderr)
                QMessageBox.information(self, "Success", success_msg)
            else:
                self.log_file("Error:")
                self.log_file(res.stderr)
                QMessageBox.critical(self, "Error", f"Operation failed:\n{res.stderr}")
        except Exception as e:
            self.log_file(f"Exception: {e}")

    def log_file(self, msg):
        self.file_log.append(msg)


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    # Set window icon if available
    script_dir = os.path.dirname(os.path.realpath(__file__))
    icon_path = os.path.join(script_dir, "org.xfce.panel.netload.svg")
    if os.path.exists(icon_path):
        app.setWindowIcon(QIcon(icon_path))

    window = PQToolWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
