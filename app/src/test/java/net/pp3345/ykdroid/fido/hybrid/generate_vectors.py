"""Independent CTAP 2.2 section 11.5 fixtures; requires Python PyCryptodome.

Run this file to regenerate public deterministic test data. These scalars and
secrets are test constants, never production keys. No Java implementation is used.
"""
import hashlib
import hmac
from Crypto.Cipher import AES
from Crypto.PublicKey import ECC


def hkdf(ikm, salt, info, size):
    prk = hmac.digest(salt or bytes(32), ikm, "sha256")
    previous = b""
    result = b""
    for counter in range(1, (size + 31) // 32 + 1):
        previous = hmac.digest(prk, previous + info + bytes([counter]), "sha256")
        result += previous
    return result[:size]


def point(key):
    return b"\x04" + int(key.pointQ.x).to_bytes(32, "big") + int(key.pointQ.y).to_bytes(32, "big")


def shared(ours, peer):
    return int((peer.pointQ * ours.d).x).to_bytes(32, "big")


def encrypt(key, nonce, aad, data):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(aad)
    body, tag = cipher.encrypt_and_digest(data)
    return body + tag


class State:
    def __init__(self):
        self.ck = b"Noise_KNpsk0_P256_AESGCM_SHA256".ljust(32, b"\0")
        self.h = self.ck

    def hash(self, value):
        self.h = hashlib.sha256(self.h + value).digest()

    def key(self, value):
        output = hkdf(value, self.ck, b"", 64)
        self.ck, self.k = output[:32], output[32:]

    def key_hash(self, value):
        output = hkdf(value, self.ck, b"", 96)
        self.ck, self.k = output[:32], output[64:]
        self.hash(output[32:64])

    def tag(self):
        result = encrypt(self.k, bytes(12), self.h, b"")
        self.hash(result)
        return result


def decimal(value):
    widths = [0, 3, 5, 8, 10, 13, 15, 17]
    return "".join(str(int.from_bytes(value[i:i + 7], "little")).zfill(widths[len(value[i:i + 7])])
                   for i in range(0, len(value), 7))


def frame(key, sequence, plaintext):
    padding = 32 - len(plaintext) % 32
    data = plaintext + bytes(padding - 1) + bytes([padding - 1])
    return encrypt(key, bytes(8) + sequence.to_bytes(4, "big"), b"", data)


def out(name, value):
    print(name + "=" + (value.hex() if isinstance(value, bytes) else value))


secret = bytes(range(16))
advert_plain = b"\0" + bytes(range(0x10, 0x1a)) + bytes.fromhex("aabbcc0000")
eid = hkdf(secret, b"", b"\x01\0\0\0", 64)
tunnel = hkdf(secret, b"", b"\x02\0\0\0", 16)
psk = hkdf(secret, advert_plain, b"\x03\0\0\0", 32)
advert_body = AES.new(eid[:32], AES.MODE_ECB).encrypt(advert_plain)
advert = advert_body + hmac.digest(eid[32:], advert_body, "sha256")[:4]
bad_flags_body = AES.new(eid[:32], AES.MODE_ECB).encrypt(b"\x01" + advert_plain[1:])
reserved_server_body = AES.new(eid[:32], AES.MODE_ECB).encrypt(advert_plain[:14] + b"\x02\0")
identity = ECC.construct(curve="P-256", d=1)
initiator = ECC.construct(curve="P-256", d=2)
responder = ECC.construct(curve="P-256", d=3)
compressed = bytes([2 + int(identity.pointQ.y) % 2]) + int(identity.pointQ.x).to_bytes(32, "big")
cbor = b"\xa6\x00\x58\x21" + compressed + b"\x01\x50" + secret + bytes.fromhex("0202031a6553f10004f405626761")
state = State()
state.hash(b"\x01")
state.hash(point(identity))
state.key_hash(psk)
state.hash(point(initiator))
state.key(point(initiator))
initial = point(initiator) + state.tag()
state.hash(point(responder))
state.key(point(responder))
state.key(shared(responder, initiator))
state.key(shared(responder, identity))
reply = point(responder) + state.tag()
split = hkdf(b"", state.ck, b"", 64)
for name, value in [("SECRET", secret), ("ADVERT_PLAIN", advert_plain), ("EID_KEY", eid),
                    ("TUNNEL_ID", tunnel), ("PSK", psk), ("ADVERT", advert),
                    ("BAD_FLAGS_ADVERT", bad_flags_body + hmac.digest(eid[32:], bad_flags_body, "sha256")[:4]),
                    ("RESERVED_SERVER_ADVERT", reserved_server_body + hmac.digest(eid[32:], reserved_server_body, "sha256")[:4]),
                    ("COMPRESSED", compressed), ("IDENTITY", point(identity)), ("RESPONDER", point(responder)),
                    ("CBOR", cbor), ("QR", "FIDO:/" + decimal(cbor)), ("INITIAL", initial), ("REPLY", reply),
                    ("HASH", state.h), ("READ_KEY", split[:32]), ("WRITE_KEY", split[32:]),
                    ("CLIENT_0", frame(split[:32], 0, bytes.fromhex("0104"))),
                    ("CLIENT_1", frame(split[:32], 1, bytes.fromhex("0106a10102"))),
                    ("PHONE_0", frame(split[32:], 0, bytes.fromhex("a10143010203"))),
                    ("PHONE_1", frame(split[32:], 1, bytes.fromhex("0100"))),
                    ("BAD_PADDING", encrypt(split[:32], bytes(12), b"", bytes.fromhex("010420"))),
                    ("EMPTY_PADDING", encrypt(split[:32], bytes(12), b"", bytes(31) + b"\x1f"))]:
    out(name, value)
for server in [256, 257, 65535]:
    hashed = hashlib.sha256(b"caBLEv2 tunnel server domain" + server.to_bytes(2, "little") + b"\0").digest()
    value = int.from_bytes(hashed[:8], "little")
    suffix = [".com", ".org", ".net", ".info"][value & 3]
    value >>= 2
    name = "cable."
    while value:
        name += "abcdefghijklmnopqrstuvwxyz234567"[value & 31]
        value >>= 5
    out("DOMAIN_" + str(server), name + suffix)
for size in range(1, 9):
    out("DIGITS_" + str(size), decimal(bytes(range(1, size + 1))))
