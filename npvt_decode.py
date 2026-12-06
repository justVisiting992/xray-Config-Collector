"""NPVT1 (.npvt) decoding for the Telethon collector.

NapsternetV config files are encrypted with a white-box AES in CTR
mode; the key never appears, it is baked into lookup tables that ship
with the app. The table set and the table-driven cipher core here are
ported from the public NPVT-NPVS-Decrypter project (which extracted
them from the app for interoperability); the tables live in
npvt_tables.json next to this file.

On top of decryption this module converts the decrypted V2Ray
profiles into standard share links (vmess/vless/ss/trojan) so the Go
collector can treat them like any other harvested config. Profiles
that cannot be identified with certainty (SSH tunnels, unknown
config types) are skipped and counted, never guessed.
"""

import base64
import json
import os
import urllib.parse

_TABLES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "npvt_tables.json")
_tables = None


def _load_tables():
    global _tables
    if _tables is None:
        with open(_TABLES_PATH, "r", encoding="utf-8") as f:
            _tables = json.load(f)
    return _tables


class _WhiteBoxAES:
    """Table-driven AES-CTR core, ported from NPVT-NPVS-Decrypter."""

    SHIFT_ORDER = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]

    def __init__(self, tables):
        self.TY = tables["tyBoxes"]["data"]
        self.MBL = tables["mbl"]["data"]
        self.XT = tables["xorTable"]["data"]
        self.TBL = tables["tboxesLast"]["data"]

    def _core(self, block):
        buf = list(block)
        buf = [buf[self.SHIFT_ORDER[i]] for i in range(16)]
        for i11 in range(4):
            i13 = i11 * 4
            i14, i15, i16 = i13 + 1, i13 + 2, i13 + 3
            iC = self.TY[i13 * 256 + buf[i13]]
            iC2 = self.TY[i14 * 256 + buf[i14]]
            iC3 = self.TY[i15 * 256 + buf[i15]]
            iC4 = self.TY[i16 * 256 + buf[i16]]
            for i17 in range(4):
                i18 = (i11 * 24) + (i17 * 6)
                i19 = i17 * 8
                i20 = 28 - i19
                i22 = 24 - i19
                n1 = (iC >> i20) & 15
                n2 = (iC2 >> i20) & 15
                n3 = (iC3 >> i20) & 15
                n4 = (iC4 >> i20) & 15
                b10 = self.XT[(i18 * 16 + n1) * 16 + n2]
                b11 = self.XT[(i18 * 16 + n3) * 16 + n4]
                m1 = (iC >> i22) & 15
                m2 = (iC2 >> i22) & 15
                m3 = (iC3 >> i22) & 15
                m4 = (iC4 >> i22) & 15
                lo = self.XT[(i18 + 5) * 256 + self.XT[(i18 + 2) * 256 + m1 * 16 + m2] * 16
                             + self.XT[(i18 + 3) * 256 + m3 * 16 + m4]]
                hi = self.XT[(i18 + 4) * 256 + b10 * 16 + b11]
                buf[i13 + i17] = lo | (hi << 4)
            iC5 = self.MBL[i13 * 256 + buf[i13]]
            iC6 = self.MBL[i14 * 256 + buf[i14]]
            iC7 = self.MBL[i15 * 256 + buf[i15]]
            iC8 = self.MBL[i16 * 256 + buf[i16]]
            for i27 in range(4):
                i28 = (i11 * 24) + (i27 * 6)
                i29 = i27 * 8
                i30 = 28 - i29
                i31 = 24 - i29
                n1 = (iC5 >> i30) & 15
                n2 = (iC6 >> i30) & 15
                n3 = (iC7 >> i30) & 15
                n4 = (iC8 >> i30) & 15
                a1 = self.XT[(i28 * 16 + n1) * 16 + n2]
                a2 = self.XT[(i28 * 16 + n3) * 16 + n4]
                hi = self.XT[(i28 + 4) * 256 + a1 * 16 + a2]
                m1 = (iC5 >> i31) & 15
                m2 = (iC6 >> i31) & 15
                m3 = (iC7 >> i31) & 15
                m4 = (iC8 >> i31) & 15
                b1 = self.XT[(i28 + 2) * 256 + m1 * 16 + m2]
                b2 = self.XT[(i28 + 3) * 256 + m3 * 16 + m4]
                lo = self.XT[(i28 + 5) * 256 + b1 * 16 + b2]
                buf[i13 + i27] = (hi << 4) | lo
        buf = [buf[self.SHIFT_ORDER[i]] for i in range(16)]
        return bytes(self.TBL[i * 256 + buf[i]] for i in range(16))

    def _ctr(self, nonce, data):
        counter = list(nonce)
        out = bytearray(len(data))
        for off in range(0, len(data), 16):
            ks = self._core(counter)
            for i in range(15, -1, -1):
                counter[i] = (counter[i] + 1) & 0xFF
                if counter[i]:
                    break
            block = data[off:off + 16]
            for i, b in enumerate(block):
                out[off + i] = b ^ ks[i]
        return bytes(out)

    def decrypt_text(self, raw_text):
        """Decode the comma-separated NPVT1/NPVTSUB1 tokens.

        Returns a list of plaintext blocks (bytes). A token shorter
        than 32 decoded bytes cannot hold nonce + payload and is
        skipped, exactly as the reference decoder does.
        """
        out = []
        tokens = raw_text.replace("NPVTSUB1", ",").replace("NPVT1", ",").split(",")
        for tok in tokens:
            tok = tok.strip()
            if not tok:
                continue
            try:
                s = "".join(tok.split())
                s += "=" * ((-len(s)) % 4)
                blob = base64.b64decode(s)
            except (ValueError, TypeError):
                continue
            if len(blob) < 32:
                continue
            pt = self._ctr(blob[:16], blob[16:])
            if pt:
                out.append(pt)
        return out


# --- Profile -> share link conversion -------------------------------------

# Mirrors internal/sharelink.KnownSSMethod in the Go collector: the
# explicit set, plus its substring fallback for method families.
_SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "chacha20-poly1305", "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}


def _is_ss_method(method):
    if method in _SS_METHODS:
        return True
    return ("aes" in method) or ("chacha" in method) or ("2022" in method)


def _q(value):
    return urllib.parse.quote(str(value), safe="")


def _stream_params(p):
    """Query params shared by vless/trojan links, from fields that are
    actually present on the profile."""
    params = {}
    network = p.get("network") or "tcp"
    params["type"] = network
    security = p.get("security") or ""
    if security:
        params["security"] = security
    if p.get("sni"):
        params["sni"] = p["sni"]
    if p.get("host"):
        params["host"] = p["host"]
    if p.get("path"):
        params["path"] = p["path"]
    if p.get("headerType"):
        params["headerType"] = p["headerType"]
    if p.get("flow"):
        params["flow"] = p["flow"]
    if p.get("fingerPrint"):
        params["fp"] = p["fingerPrint"]
    if p.get("publicKey"):
        params["pbk"] = p["publicKey"]
    if p.get("shortId"):
        params["sid"] = p["shortId"]
    if p.get("serviceName"):
        params["serviceName"] = p["serviceName"]
    if p.get("insecure"):
        params["allowInsecure"] = "1"
    return params


def profile_to_link(profile):
    """Convert one decrypted NPV profile to a share link.

    Returns the link, or None when the profile is not a protocol the
    pool tests (SSH, unknown types) or lacks the fields its protocol
    requires. Conversion is keyed on configType: 1 VMess, 3
    Shadowsocks, 5 VLESS, 6 Trojan.
    """
    if not isinstance(profile, dict):
        return None
    p = profile.get("v2rayProfile")
    if not isinstance(p, dict):
        # SSH profiles and anything without a v2rayProfile are not
        # pool protocols.
        return None
    server = str(p.get("server") or "").strip()
    try:
        port = int(p.get("serverPort") or 0)
    except (TypeError, ValueError):
        return None
    password = str(p.get("password") or "")
    if not server or not (1 <= port <= 65535) or not password:
        return None
    remarks = profile.get("name") or p.get("remarks") or ""
    frag = "#" + _q(remarks) if remarks else ""
    ctype = p.get("configType")
    method = str(p.get("method") or "")

    if ctype == 3:  # Shadowsocks
        if not _is_ss_method(method):
            return None
        userinfo = base64.b64encode(
            f"{method}:{password}".encode("utf-8")).decode("ascii")
        return f"ss://{userinfo}@{server}:{port}{frag}"

    if ctype == 5:  # VLESS (password carries the UUID)
        params = _stream_params(p)
        if method:
            params["encryption"] = method
        qs = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        return f"vless://{password}@{server}:{port}?{qs}{frag}"

    if ctype == 1:  # VMess (password carries the UUID)
        vmess = {
            "v": "2", "ps": str(remarks), "add": server,
            "port": str(port), "id": password,
            "aid": str(p.get("alterId") or 0),
            "scy": method if method in
                   ("auto", "aes-128-gcm", "chacha20-poly1305", "none")
                   else "auto",
            "net": p.get("network") or "tcp",
            "type": p.get("headerType") or "none",
            "host": p.get("host") or "", "path": p.get("path") or "",
            "tls": p.get("security") or "", "sni": p.get("sni") or "",
        }
        b64 = base64.b64encode(
            json.dumps(vmess).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    if ctype == 6:  # Trojan
        params = _stream_params(p)
        qs = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        return f"trojan://{_q(password)}@{server}:{port}?{qs}{frag}"

    return None


class PasswordProtected(Exception):
    """The file's metadata carries a non-empty password."""


def extract_links(npvt_bytes):
    """Decrypt an .npvt file and convert its profiles.

    Returns (links, skipped). Raises PasswordProtected when the
    metadata block names a password, and ValueError when nothing in
    the file decrypts to a profile list.
    """
    text = npvt_bytes.decode("utf-8", errors="strict")
    decrypter = _WhiteBoxAES(_load_tables())
    blocks = decrypter.decrypt_text(text)
    profiles = None
    for block in blocks:
        try:
            obj = json.loads(block.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(obj, dict) and obj.get("password"):
            raise PasswordProtected(
                "npvt metadata carries a password")
        if isinstance(obj, list) and profiles is None:
            profiles = obj
        elif isinstance(obj, dict) and isinstance(
                obj.get("configs"), list) and profiles is None:
            profiles = obj["configs"]
    if profiles is None:
        raise ValueError("no profile list decrypted from npvt file")
    links, skipped = [], 0
    for profile in profiles:
        link = profile_to_link(profile)
        if link:
            links.append(link)
        else:
            skipped += 1
    return links, skipped
