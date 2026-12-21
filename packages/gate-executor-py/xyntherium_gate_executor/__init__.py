"""
xyntherium_gate_executor: check a Xyntherium gate token where the side effect happens.

ENFORCEMENT HAPPENS HERE OR NOWHERE. A token checked only by the agent that asked for it enforces nothing: the
agent is the thing being checked. Call verify_token() in the component that performs the action (the service
that moves the money, sends the email, writes the record), on the token AND on the action it is about to
perform, and refuse on any difference. Then report what happened to POST /v1/gate/reconcile.

    r = verify_token(token, {"principal": ..., "action": ..., "target": ..., "parameters": ..., "scope": [...]},
                     audience="payments-executor", current_state={"escrow:7781": 12},
                     nonce_store=MemoryNonceStore())
    if not r["ok"]:
        refuse(r["refusal"], r["detail"])

It checks both signatures (Ed25519 and ML-DSA-65, FIPS 204: both must verify, never either), the times (60 s
of clock skew), the audience, the caller key and delegating user when you say which you expect, every part of
the action (principal, action, target, parameters by hash, scope, and the whole action by its canonical hash),
the explicit limits, the state versions, and single use through your nonce store.

Python 3.8+, standard library only. Ed25519 and ML-DSA verification are implemented here with hashlib (the
same code as the published receipt verifier, verify_receipt.py): public data only, nothing secret, so their
speed (about a tenth of a second per ML-DSA signature) and lack of constant-time arithmetic do not matter.
"""
import base64
import datetime
import hashlib
import json
import re
import urllib.error
import urllib.request

TOKEN_V2 = "interlock-token-2"
# Version 4 (2026-12-20): what the gate issues now. A version 2 token that also names, inside its signed bytes, its signature
# suite, what it pays (or None) and the authority it rests on (or None). Version 2 is still read, and names none of them.
TOKEN_V4 = "interlock-token-4"
# Signature suites: a version 4 token names one, and every signature it lists is required.
SUITES = {
    "xyn-hybrid-ed25519-mldsa65/1": ["Ed25519", "ML-DSA-65"],
    "xyn-hybrid-ed25519-mldsa87/1": ["Ed25519", "ML-DSA-87"],
}
# This executor's policy: the suites it accepts. A known suite that is not here is refused.
ACCEPTED_SUITES = ["xyn-hybrid-ed25519-mldsa65/1"]
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def suite_problem(suite, named, accepted=None):
    """What is wrong with the suite a token names, given the algorithms it names inside its signed bytes; or None."""
    accepted = ACCEPTED_SUITES if accepted is None else accepted
    if not isinstance(suite, str) or not suite:
        return "it names no signature suite"
    want = SUITES.get(suite)
    if want is None:
        return 'its signature suite "%s" is not one this verifier knows' % suite[:80]
    if suite not in accepted:
        return "its signature suite %s is not one this verifier accepts (it accepts %s)" % (suite, ", ".join(accepted) or "none")
    if list(named) != want:
        return "suite %s requires %s, and it names %s" % (suite, " and ".join(want), " and ".join(str(a) for a in named) or "nothing")
    return None


def _claims_problem(c):
    """What is wrong with what a version 4 token says it pays and rests on; None when both are whole (each may be None)."""
    if "payment" not in c:
        return "it does not say what it pays (payment), not even that it pays nothing"
    p = c["payment"]
    if p is not None:
        if not isinstance(p, dict):
            return "its payment cannot be read"
        whole = isinstance(p.get("minor_units"), int) and not isinstance(p.get("minor_units"), bool)
        if not isinstance(p.get("rail"), str) or not p.get("rail") or not isinstance(p.get("currency"), str) or not p.get("currency") or not isinstance(p.get("amount_minor"), str) or not re.match(r"^[0-9]{1,38}$", p["amount_minor"]) or not whole or (p.get("provider") is not None and not isinstance(p.get("provider"), str)):
            return "its payment does not name a rail, a currency and a whole amount"
        hashes_ok = isinstance(p.get("payee_hash"), str) and _HEX64.match(p["payee_hash"]) and all(p.get(k) is None or (isinstance(p.get(k), str) and _HEX64.match(p[k])) for k in ("routing_hash", "reference_hash"))
        if not hashes_ok:
            return "its payment does not name the payee by hash"
        if any(k not in ("rail", "provider", "currency", "amount_minor", "minor_units", "payee_hash", "routing_hash", "reference_hash") for k in p):
            return "its payment carries a field this version does not have"
    if "authority" not in c:
        return "it does not say which authority it rests on (authority), not even that it rests on none"
    a = c["authority"]
    if a is not None and (not isinstance(a, dict) or (a.get("contract") is not None and (not isinstance(a.get("contract"), str) or not a.get("contract"))) or not isinstance(a.get("blocks"), list) or any(not isinstance(b, str) or not b for b in a["blocks"]) or any(k not in ("contract", "blocks") for k in a)):
        return "its authority cannot be read"
    return None

CLOCK_SKEW_SECONDS = 60

# The published keys (https://www.xyntherium.com/v1/gate/token-keys), with the day each began signing and, once
# retired, the day it stopped. A token made outside them is refused.
# keys:gate_token (written by scripts/keys-sync.mjs)
BUILT_IN_KEYS = {
    "ed25519": [{"key_id": "dc95355a19862358", "public_key": "A66wvFUIpgdR-sKFZHi5QfQS8IILE9jeN6pwqKfGkC0", "since": "2026-12-06"}],
    "mldsa": [{"key_id": "419e6f9db1da129a", "public_key": "4hVqMBVNJ9pqd-DKAwhNQFzqdy3CERYkG37U_8j27lfSPDJJuOCqhsBjFg1OcjI6Y-aEHoeReuZfW0xn3XOOEb1IgjKDlCCedvgP06iO-AXPgjHs8LGfn3J_lvnoRnH6IooKW3Jk5vnhXc82L7imFczQBsToEGwHwoFpmeAcY3sWfypdgxR0Fw-cQMB0iCr3haPiKOHUK-W2e66aw6R08utGUdan1BuzUvJfhVSz5GhJP3RlaVw0eIzmhjWAKweZo1x8m7sPA_G-6qvwnwLUhPPcMyRdR6GvZ4g3mNCqw7Nvr982Ogt1OF2mRn0sIgw21s_-Ep5tj-oq_ZEpAxQq7BgSaRPEDwts-6NJv8GQeDyTJqe9WI4LvO5Kfiu7h8ZfUfpf0CMXQozSuk5OQiX-pqu55D8DMdzx4IOCtOxJQisBanx0roowfIOlamVAvLbd8GU7nvsCQxKn9w_bw0K_F-cKl1-0AXsdzC0YSTkDsHZiWdslbdALSrCsnvO0jiV-8jmZRppwlo1K0IDHPaddOR6bNeYjHqX1kG4iC7D5gKMxJHwXhMcMpPhdzNVmixG-u6VPE3hOva35IkFrH0dQg4a82Pbb09pjM7AJ1TuEKlntshYogVDLbyFL2SpDO1dCRVqBzyv1fQ6eMXOzY0t_yvlxtnw_Twrcf6iWVGF9ybVlOSE3CjC0ucEYULFFR0bgs6rADInijj31ZPBNTQJNBpFw9xrLL900qEGtxtGU-XjS6m6gowntxr1rKppfbzCvpKFAUA7uaOHrTvBySiiSR62NypTeGFsaCulspVGXWzEc6pZiTeyTc9zlQsSAHnmffV0k3OQfjD6aFTNnlUP28zdNyINBcrUSKgzyroIHJAuLErMwaQcJtsc8hW3ozYqyhXk7wy4LLdX_9MdaKzLfwBv78gCWa5ifCPqtATcIe6sFlYMxpD6AzupSN0LukUqasG1-CDrrWCjiqAmfvxf2I7vTJLuAUn047xmym0GzNM8yAjSFpaV-3788l0Tx2dRG7cEYLv8BgdUHVLl4cZ46I8NDkSpv2p431Q5S6hMfHAWIr9TR7SH9J3G4pKi68xcjOJnfrHftfbD2XVxttzgeiCoyDTiZU9qXcNVOI3vLepgUnM8ZjzafDgEV8tzAd1IuAHidgP6Vx9-Mji3kPK9hGK4nsZUphfKvYcc0Fj3r0v2ZAhzyHuMjIbyJMqE4su7HQ9EPCQn6VGezDZOd-6USb99fD3UH8FW1H_K37pejbAyuFApNGbUw0bcLhxPPQDpSJkKTeLC9sOets8PlXuqjsxuuSu7w_EAUUKQ68lrUhfy8A26F3q700rNfXpTHeQ_zftDMdAZBmelUtEhA0wFxabz-G2WIsfIhCH1OfaEpiZWAxNueNGgsdVe4BaKueVN4ewGftIJzcvMOGexV9PozrrT4Wpi27hzbvZqmvvuWeyxdb95FnulX_neB5dXs9AJ0mgq1S8KXL9x4UI-MVwzR0tOPjEKSij95sWR1kEJaRKM_3Ktv3IWuSlpfNi2RGYD3g8UKDKTUaMCMuQ75iDN_D3Rg9Agn-9wQNFz12Kq8M1B2OliOL6N_R3ggTIFAg0pjsLbZy8dOnCcjuhO1LZoIxFt6b-2FIke_O-L2uaBFTA4Z-fIcm3GPmYryH7GdM9fNWGEMXez-G2n97Ajb1IFL9D8B-zj85F57vtAwp2jD6f3nevZq1ImffgDUGvZN7_Oc6w8RZsoxQeCQvw5G9G0ZpdNxyC6oGKSARpe0kH3YxNFHZTw7rbHKVW8cDnw8dbrHPj7VYB_WOwoMqZmEStgHXo_QYrs4Xup6iFEAsKjXNeffWhZMLde_DP0r0k6mTsT7mzd8ouw0mhSQvVbo1Kzyvk8n-0EyjWegTTiVYS3azxQg2vIf_VdlLf0VsYKNZ1MeJifyo3NVB9a74O-cI2xHRiW9AD2pwfIWUW8DPM4Lc6faUX2fvsfQWNXIgfXTIzTExWm540-SJbslCnrpX9row1D-lDiINnkdMOGovVg2eyUHCQ306MFc_vBjFNCFBO3-wnifDGmhVrg4_whO15Qld8qLbj3N8YBUREsYj5MTCkME2mNAdd1GCTdAEK3EfdHBSBm8398AUH9E56YEQM4qpG4s3t2n6x4s_lb7E2SY3qhuvIeQiKLzgKU8vuaoIaZR8oug4pctZB1ngle0ZAnQRWOhI_7h3ICR4K8U0GfU344xirhtttry50Y3koaNWaQuG8UskDtWFqrTP_G-gMViZcE5K7o6WxB_eB5C5U1wvLsYKCDiFVWhwZ_ACekR2wgzi2d5BJEp7IAgcm3Mv5htzi7w9uuwmgCAScdIv2ZrEX1k7V5n4YJY_bZhwi3yX3-cMeWwzNJRxq1zZOH4Pu4r7qKzPTqn0fVhuY4nYOYdLiz4Iauskh5YMc_xeNJ-fpRHJIiWHlkWSoks7qehQ0yfppeFTOnP2vDGvKFGzKyNhTopP8LafynV2aq7R77aipDzIT3Q7NiVLRHQNlEC8TCdWeYzzSnzzdjsIi9LWRI6gy1PqNL52Nidcvb9ADKfhHJ0Kl1_MUgUcqWxrERWQf7JwTiYoX3XasRmBWnbwkelTuE", "since": "2026-12-08"}],
}
# end keys

# --- Ed25519 (RFC 8032, section 6) -----------------------------------------------------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _inv(x):
    return pow(x, P - 2, P)


def _add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D % P
    DD = 2 * a[2] * b[2] % P
    E, F, G, H = B - A, DD - C, DD + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _mul(s, point):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, point)
        point = _add(point, point)
        s >>= 1
    return q


def _equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * _inv(D * y * y + 1) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_GY = 4 * _inv(5) % P
_GX = _recover_x(_GY, 0)
BASE = (_GX, _GY, 1, _GX * _GY % P)


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def ed25519_verify(public, message, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % L
    return _equal(_mul(s, BASE), _add(r, _mul(h, a)))


# --- Keys, hashes, canonical JSON -------------------------------------------------------------


# --- ML-DSA (FIPS 204) signature verification: hashlib only, public data only --------------------

_Q = 8380417
_D = 13
# name: (k, l, bits of gamma1, gamma2, tau, bytes of c~, omega, eta)
_MLDSA = {
    "ML-DSA-44": (4, 4, 17, (_Q - 1) // 88, 39, 32, 80, 2),
    "ML-DSA-65": (6, 5, 19, (_Q - 1) // 32, 49, 48, 55, 4),
    "ML-DSA-87": (8, 7, 19, (_Q - 1) // 32, 60, 64, 75, 2),
}
_ZETAS = [pow(1753, int("{:08b}".format(i)[::-1], 2), _Q) for i in range(256)]


def _shake256(data, n):
    return hashlib.shake_256(data).digest(n)


def _ntt(w):
    w = list(w)
    m, ln = 0, 128
    while ln >= 1:
        for start in range(0, 256, 2 * ln):
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + ln):
                t = z * w[j + ln] % _Q
                w[j + ln] = (w[j] - t) % _Q
                w[j] = (w[j] + t) % _Q
        ln //= 2
    return w


def _intt(w):
    w = list(w)
    m, ln = 256, 1
    while ln < 256:
        for start in range(0, 256, 2 * ln):
            m -= 1
            z = -_ZETAS[m]
            for j in range(start, start + ln):
                t = w[j]
                w[j] = (t + w[j + ln]) % _Q
                w[j + ln] = z * (t - w[j + ln]) % _Q
        ln *= 2
    return [8347681 * x % _Q for x in w]


def _unpack(data, bits):
    acc = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(acc >> (bits * i)) & mask for i in range(256)]


def _rej_ntt_poly(seed):
    """A polynomial of the public matrix, already in NTT form (FIPS 204, Algorithm 30)."""
    n = 840
    while True:
        s = hashlib.shake_128(seed).digest(n)
        out = []
        for i in range(0, len(s) - 2, 3):
            z = ((s[i + 2] & 127) << 16) | (s[i + 1] << 8) | s[i]
            if z < _Q:
                out.append(z)
                if len(out) == 256:
                    return out
        n *= 2


def _sample_in_ball(c_tilde, tau):
    """The challenge polynomial: tau coefficients of +1 or -1, the rest 0 (Algorithm 29)."""
    n = 8 + 256
    while True:
        s = _shake256(c_tilde, n)
        signs = int.from_bytes(s[:8], "little")
        c = [0] * 256
        pos = 8
        ok = True
        for i in range(256 - tau, 256):
            while True:
                if pos >= len(s):
                    ok = False
                    break
                j = s[pos]
                pos += 1
                if j <= i:
                    break
            if not ok:
                break
            c[i] = c[j]
            c[j] = _Q - 1 if (signs >> (i + tau - 256)) & 1 else 1
        if ok:
            return c
        n *= 2


def _hints(y, k, omega):
    """The hint, or None when it is not encoded the one way allowed (Algorithm 21)."""
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


def _use_hint(h, r, gamma2):
    m = (_Q - 1) // (2 * gamma2)
    r0 = r % (2 * gamma2)
    if r0 > gamma2:
        r0 -= 2 * gamma2
    if r - r0 == _Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r - r0) // (2 * gamma2)
    if h:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def mldsa_verify(alg, public, message, signature, context=b"", interface="external"):
    """True when `signature` is a valid ML-DSA signature of `message` under `public` (FIPS 204, Algorithms 3 and 8).

    `interface` is "external" for ordinary use. "internal" (the message is the already formatted M') and
    "mu" (the message is the 64-byte message representative) exist so that NIST's test vectors can be run.
    """
    if alg not in _MLDSA:
        return False
    k, l, g1bits, gamma2, tau, clen, omega, eta = _MLDSA[alg]
    gamma1 = 1 << g1bits
    zbytes = 32 * (g1bits + 1)
    if len(public) != 32 + 320 * k or len(signature) != clen + l * zbytes + omega + k or len(context) > 255:
        return False
    rho = public[:32]
    t1 = [_unpack(public[32 + 320 * i : 32 + 320 * (i + 1)], 10) for i in range(k)]
    c_tilde = signature[:clen]
    z = []
    for i in range(l):
        packed = _unpack(signature[clen + zbytes * i : clen + zbytes * (i + 1)], g1bits + 1)
        z.append([gamma1 - v for v in packed])
    h = _hints(signature[clen + l * zbytes :], k, omega)
    if h is None:
        return False
    if any(abs(v) >= gamma1 - tau * eta for poly in z for v in poly):
        return False
    if interface == "mu":
        mu = message
    else:
        formatted = message if interface == "internal" else bytes([0, len(context)]) + context + message
        mu = _shake256(_shake256(public, 64) + formatted, 64)
    c_hat = _ntt(_sample_in_ball(c_tilde, tau))
    z_hat = [_ntt([v % _Q for v in poly]) for poly in z]
    w1bits = 6 if gamma2 == (_Q - 1) // 88 else 4
    packed_w1 = 0
    for i in range(k):
        acc = [0] * 256
        for j in range(l):
            a = _rej_ntt_poly(rho + bytes([j, i]))
            zj = z_hat[j]
            for n in range(256):
                acc[n] += a[n] * zj[n]
        t_hat = _ntt([(v << _D) % _Q for v in t1[i]])
        w = _intt([(acc[n] - c_hat[n] * t_hat[n]) % _Q for n in range(256)])
        for n in range(256):
            packed_w1 |= _use_hint(h[i][n], w[n], gamma2) << (w1bits * (256 * i + n))
    w1 = packed_w1.to_bytes(32 * w1bits * k, "little")
    return _shake256(mu + w1, clen) == c_tilde


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _from_text(s):
    t = str(s).strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", t):
        return bytes.fromhex(t)
    t = t.replace("-", "+").replace("_", "/")
    return base64.b64decode(t + "=" * (-len(t) % 4))


def public_raw(key):
    """The raw 32 bytes of a public key given as base64url, base64, hex or an SPKI PEM."""
    m = re.search(r"-----BEGIN PUBLIC KEY-----(.+?)-----END PUBLIC KEY-----", str(key), re.S)
    raw = base64.b64decode(re.sub(r"\s+", "", m.group(1)))[12:] if m else _from_text(key)
    if len(raw) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return raw


def key_id_of(raw):
    return sha256(raw)[:16]


def jcs(v):
    """RFC 8785 canonical JSON. Receipts hold whole numbers only."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if abs(v) > 2**53 - 1:
            raise ValueError("a receipt never holds a number that large")
        return str(v)
    if isinstance(v, float):
        raise ValueError("a receipt never holds a number that is not a whole number")
    if isinstance(v, str):
        v.encode("utf-8")  # a lone surrogate is not allowed, and raises here
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(v[k]) for k in keys) + "}"
    raise ValueError("cannot canonicalize a %s" % type(v).__name__)


def _es_number(x):
    """A number as ECMAScript's Number.prototype.toString writes it (RFC 8785, section 3.2.2.3)."""
    import decimal

    if isinstance(x, bool):
        raise ValueError("not a number")
    if isinstance(x, int):
        return str(x)
    if x != x or x in (float("inf"), float("-inf")):
        raise ValueError("a record holds a number that is not finite")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    t = decimal.Decimal(repr(abs(x))).as_tuple()
    # digits, exponent with the value = int(all_digits) * 10**exponent; drop leading zeros and trailing zeros.
    all_digits = "".join(str(d) for d in t.digits)
    exp = t.exponent
    stripped = all_digits.rstrip("0")
    exp += len(all_digits) - len(stripped)
    s = stripped.lstrip("0") or "0"
    k = len(s)
    n = exp + k
    if k <= n <= 21:
        out = s + "0" * (n - k)
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + s
    else:
        e = n - 1
        out = (s if k == 1 else s[0] + "." + s[1:]) + "e" + ("+" if e > 0 else "-") + str(abs(e))
    return sign + out


def _jcs_any(v):
    """RFC 8785 for any JSON value, numbers included (records may hold numbers that are not whole)."""
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return jcs(v)
    if isinstance(v, (int, float)):
        return _es_number(v)
    if isinstance(v, list):
        return "[" + ",".join(_jcs_any(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _jcs_any(v[k]) for k in keys) + "}"
    raise ValueError("cannot canonicalize a %s" % type(v).__name__)



# --- the token check ------------------------------------------------------------------------------


def _h(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def parameters_hash(p):
    return _h(_jcs_any(p))


def action_hash(action, target, parameters, scope):
    return _h(_jcs_any({"action": action, "target": target, "parameters": parameters, "scope": sorted(scope)}))


def user_hash(user):
    return _h("xyntherium-gate-user:" + user)


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and x == x and x not in (float("inf"), float("-inf"))


def limit_breach(limits, parameters):
    if not limits:
        return None
    p = parameters if isinstance(parameters, dict) else {}
    for k in ("amount", "quantity"):
        if k not in limits:
            continue
        if not _num(p.get(k)):
            return 'a limit on "%s" is set, and the action carries no numeric "%s"' % (k, k)
        if p[k] > limits[k]:
            return '"%s" %s is over the limit of %s' % (k, p[k], limits[k])
    if "currency" in limits and p.get("currency") != limits["currency"]:
        return '"currency" is not the one allowed (%s)' % limits["currency"]
    if "destination" in limits and p.get("destination") != limits["destination"]:
        return '"destination" is not the one allowed'
    return None


def _ms(s):
    try:
        return datetime.datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp() * 1000
    except ValueError:
        return None


class MemoryNonceStore:
    """One process's nonce store: enough for a single executor instance, not for a fleet."""

    def __init__(self):
        self.seen = {}

    def spend(self, nonce, expires_ms, now_ms):
        for k in [k for k, exp in self.seen.items() if exp < now_ms]:
            del self.seen[k]
        if nonce in self.seen:
            return False
        self.seen[nonce] = expires_ms + (CLOCK_SKEW_SECONDS * 2 + 900) * 1000
        return True


def _sig_ok(alg, public_b64, message, sig_b64):
    try:
        pub = _from_text(public_b64)
        sig = _from_text(sig_b64)
        if alg == "Ed25519":
            return ed25519_verify(pub, message, sig)
        return mldsa_verify("ML-DSA-65", pub, message, sig)
    except Exception:  # noqa: BLE001 - any failure to parse is a failure to verify
        return False


def verify_token(token, doing, audience, keys=None, caller_key=None, on_behalf_of=None, current_state=None, nonce_store=None, now=None, destination=None, agent_id=None, suites=None):
    """Check a v2 token against the action you are about to perform; spend it when you pass a nonce store.

    Returns {"ok": True, "claims": ..., "spent": bool} or {"ok": False, "refusal": code, "detail": text}.
    """
    keys = keys or BUILT_IN_KEYS
    now_ms = (now.timestamp() * 1000) if isinstance(now, datetime.datetime) else (now if now is not None else datetime.datetime.now(datetime.timezone.utc).timestamp() * 1000)

    def no(refusal, detail):
        return {"ok": False, "refusal": refusal, "detail": detail}

    s = lambda x: isinstance(x, str) and len(x) > 0  # noqa: E731
    if not s(audience):
        return no("wrong_audience", "Pass this executor's own audience name.")
    if not isinstance(token, dict):
        return no("malformed", "The token is not an object.")
    c = token.get("claims")
    if not isinstance(c, dict) or c.get("v") not in (TOKEN_V2, TOKEN_V4):
        return no("malformed", "The token is not a %s or %s token." % (TOKEN_V2, TOKEN_V4))
    for k in ("jti", "nonce", "action_hash", "principal", "action", "target", "parameters_hash", "audience", "decision_id", "account", "issued_at", "expires_at"):
        if not s(c.get(k)):
            return no("malformed", 'The token\'s "%s" is missing.' % k)
    if not isinstance(c.get("scope"), list) or not isinstance(c.get("post_conditions"), list) or not isinstance(c.get("state"), list) or not c.get("policy"):
        return no("malformed", "The token is missing its scope, policy, post-conditions or state bindings.")
    sw = c.get("signed_with") or {}
    also = sw.get("also") if isinstance(sw, dict) else None
    if sw.get("alg") != "Ed25519" or not s(sw.get("key_id")) or not isinstance(also, list) or len(also) != 1 or (also[0] or {}).get("alg") != "ML-DSA-65" or not s((also[0] or {}).get("key_id")):
        return no("malformed", "The token does not name its two signatures inside its signed bytes.")
    # Version 4 names its suite, its payment and its authority. Version 2 names none of them, and one that does is not what it says.
    if c.get("v") == TOKEN_V4:
        wrong = _claims_problem(c)
        if wrong:
            return no("malformed", "The token is not whole: %s." % wrong)
        suite = suite_problem(sw.get("suite"), [sw.get("alg")] + [(x or {}).get("alg") for x in also], suites)
        if suite:
            return no("suite_refused", "The token is refused for its signature suite: %s." % suite)
    elif "suite" in sw or "payment" in c or "authority" in c:
        return no("malformed", "A %s token names no signature suite, payment or authority, and this one does." % TOKEN_V2)
    sigs = token.get("signatures") if isinstance(token.get("signatures"), list) else []
    ed = next((x for x in sigs if isinstance(x, dict) and x.get("alg") == "Ed25519"), None)
    pq = next((x for x in sigs if isinstance(x, dict) and x.get("alg") == "ML-DSA-65"), None)
    if not ed or not pq or not s(ed.get("value")) or not s(pq.get("value")):
        return no("signature_missing", "A v2 token carries an Ed25519 and an ML-DSA-65 signature; one is missing.")
    if ed.get("key_id") != sw["key_id"] or pq.get("key_id") != also[0]["key_id"]:
        return no("bad_signature", "A signature names a different key from the one the token was signed with.")
    ek = next((k for k in keys["ed25519"] if k["key_id"] == sw["key_id"]), None)
    pk = next((k for k in keys["mldsa"] if k["key_id"] == also[0]["key_id"]), None)
    if not ek or not pk:
        return no("unknown_key", "The token was signed with a key this executor does not trust.")
    day = c["issued_at"][:10]
    for k in (ek, pk):
        if k.get("since") and day < k["since"]:
            return no("unknown_key", "Key %s began signing on %s, and this token is from %s." % (k["key_id"], k["since"], day))
        if k.get("until") and day > k["until"]:
            return no("unknown_key", "Key %s stopped signing on %s, and this token is from %s." % (k["key_id"], k["until"], day))
    message = _jcs_any(c).encode("utf-8")
    if not _sig_ok("Ed25519", ek["public_key"], message, ed["value"]):
        return no("bad_signature", "The Ed25519 signature does not match the claims.")
    if not _sig_ok("ML-DSA-65", pk["public_key"], message, pq["value"]):
        return no("bad_signature", "The ML-DSA-65 signature does not match the claims.")

    issued, expires = _ms(c["issued_at"]), _ms(c["expires_at"])
    if issued is None or expires is None:
        return no("malformed", "The token's times are not readable.")
    skew = CLOCK_SKEW_SECONDS * 1000
    if now_ms + skew < issued:
        return no("not_yet_valid", "The token is issued ahead of now.")
    if now_ms - skew > expires:
        return no("expired", "The token expired at %s." % c["expires_at"])
    if c["audience"] != audience:
        return no("wrong_audience", "The token is for another executor.")
    # A binding this verifier cannot check is refused, never passed over (the TypeScript executor does the same).
    if "destination" in c and c["destination"] != destination:
        return no("wrong_destination", "The token may be executed only at its own destination: pass where you are acting.")
    if "cnf" in c:
        return no("pop_missing", "The token is bound to a holder's key, and this verifier does not check the proof: spend it online.")
    if "may_delegate" in c and c["may_delegate"] is not False:
        return no("malformed", "A gate token never grants authority to delegate.")
    if "revocation_unread" in c:
        return no("revocation_unchecked", "This token was issued while the revocation state could not be read: spend it online, which checks it again.")
    if agent_id is not None and c.get("agent") != agent_id:
        return no("wrong_agent", "The token was issued to another agent, or to none.")
    if caller_key is not None and c.get("caller_key") != caller_key:
        return no("wrong_caller", "The token was requested with a different API key.")
    if c.get("delegating_user_hash") is not None and (on_behalf_of is None or user_hash(on_behalf_of) != c["delegating_user_hash"]):
        return no("wrong_user", "The token was approved on behalf of a different user, or you did not say whom you act for.")
    for k, code in (("principal", "wrong_principal"), ("action", "wrong_action"), ("target", "wrong_target")):
        if doing.get(k) != c[k]:
            return no(code, 'The token authorizes "%s".' % c[k])
    if parameters_hash(doing.get("parameters")) != c["parameters_hash"]:
        return no("parameters_differ", "The parameters are not the ones that were authorized.")
    outside = [x for x in doing.get("scope", []) if x not in c["scope"]]
    if outside:
        return no("out_of_scope", "Outside the token's scope: %s." % ", ".join(outside[:5]))
    if action_hash(doing["action"], doing["target"], doing.get("parameters"), c["scope"]) != c["action_hash"]:
        return no("action_differs", "The action as a whole does not hash to the one that was authorized.")
    breach = limit_breach(c.get("limits"), doing.get("parameters"))
    if breach:
        return no("over_limit", "The action is outside the token's limits: %s." % breach)
    for b in c["state"]:
        cur = (current_state or {}).get(b["resource"])
        if cur is None:
            return no("state_unknown", 'Pass the version of "%s" you see now in current_state.' % b["resource"])
        if _js_str(cur) != _js_str(b["version"]):
            return no("stale_state", 'The token was approved against version %s of "%s", and you see %s.' % (b["version"], b["resource"], cur))
    if nonce_store is None:
        return {"ok": True, "claims": c, "spent": False}
    try:
        fresh = nonce_store.spend(c["nonce"], expires, now_ms)
    except Exception as e:  # noqa: BLE001
        return no("nonce_unavailable", "Whether this token was used before could not be established: %s" % str(e)[:160])
    if not fresh:
        return no("already_used", "This token has been presented before. A token authorizes one execution.")
    return {"ok": True, "claims": c, "spent": True}


def _js_str(v):
    """String(v) as JavaScript writes it, so 12 and "12" compare as the TypeScript checker compares them."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return _es_number(v)
    return str(v)


def guard_payout(token, payout, action, audience, api_key, on_behalf_of=None, agent_id=None, keys=None, base_url="https://www.xyntherium.com", timeout=15.0, now=None, opener=None):
    """The one call a payout service makes immediately before it hands a payment to a rail.

    The payout you are ABOUT TO SEND takes the place of the one that was approved, and the token is checked against that:
    a changed amount, currency, payee, account, rail or reference is another action, and is refused here. Then the token
    is spent with Xyntherium, where every limit is checked again.

    Returns {"proceed": True, "payment_id", "rail_idempotency_key", "decision_id"}: submit with that idempotency key, or
    {"proceed": False, "reason", "detail", "retry"}: do not send. Every error is the second. When the answer is lost the
    token may have been spent: settle from your own records that nothing was sent, then ask the gate again.

    It controls the route it is called on. A payout sent without calling it is not stopped; send your rail's settlement
    events to Xyntherium (POST /v1/exposure/events) and it is detected.
    """

    def stop(reason, detail, retry=False):
        return {"proceed": False, "reason": reason, "detail": detail, "retry": retry}

    try:
        if not isinstance(payout, dict) or not isinstance(payout.get("rail"), str):
            return stop("no_payout", "Pass the payout you are about to send.")
        if not isinstance(action, dict) or not isinstance(action.get("parameters"), dict):
            return stop("no_action", "Pass the action as the gate was asked about it.")
        doing = dict(action, parameters=dict(action["parameters"], payment=payout))
        local = verify_token(token, doing, audience, keys=keys, on_behalf_of=on_behalf_of, now=now, agent_id=agent_id)
        if not local["ok"]:
            return stop(local["refusal"], local["detail"])
        claims = local["claims"]
        context = {"audience": audience}
        if on_behalf_of is not None:
            context["on_behalf_of"] = on_behalf_of
        if agent_id is not None:
            context["agent_id"] = agent_id
        body = json.dumps({"token": token, "action": doing, "spend": True, "context": context}, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(base_url + "/v1/gate/verify-token", data=body, method="POST", headers={"content-type": "application/json", "authorization": "Bearer " + api_key})
        try:
            with (opener or _NO_REDIRECT).open(request, timeout=timeout) as res:
                status, raw = res.status, res.read(1_000_000)
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read(1_000_000)
        try:
            a = json.loads(raw.decode("utf-8"))
        except ValueError:
            a = None
        if not isinstance(a, dict):
            return stop("spend_unanswered", "The gate answered %s. Whether the token was spent is not known." % status)
        if status == 503 and isinstance(a.get("error"), dict) and a["error"].get("code") == "spend_busy":
            return stop("spend_busy", "What the token rests on was changing. Nothing was spent.", True)
        if status != 200:
            return stop("spend_unanswered", "The gate answered %s. Whether the token was spent is not known." % status)
        if a.get("valid") is not True or a.get("spent") is not True:
            return stop(a["refusal"] if isinstance(a.get("refusal"), str) else "refused", a["detail"] if isinstance(a.get("detail"), str) else "The gate refused the spend.")
        pay = a.get("payment")
        if not isinstance(pay, dict) or not isinstance(pay.get("payment_id"), str) or not isinstance(pay.get("rail_idempotency_key"), str) or not re.fullmatch(r"[0-9a-f]{64}", pay["rail_idempotency_key"]):
            return stop("no_payment_record", "The token was spent, and the answer names no payment record.")
        if a.get("decision_id") != claims["decision_id"]:
            return stop("answer_mismatch", "The answer is about another decision.")
        return {"proceed": True, "payment_id": pay["payment_id"], "rail_idempotency_key": pay["rail_idempotency_key"], "decision_id": claims["decision_id"]}
    except Exception as e:  # noqa: BLE001
        return stop("spend_unanswered", "No answer that can be used: %s. Whether the token was spent is not known." % str(e)[:160])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_NO_REDIRECT = urllib.request.build_opener(_NoRedirect)
