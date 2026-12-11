#!/usr/bin/env python3
"""Vérification indépendante des vecteurs d'Obsidienne.

Écrit d'après docs/design/format.md seulement, sans rien partager avec le
code Rust : HKDF-SHA-512, Argon2id et ChaCha20-Poly1305 viennent de la
bibliothèque Python `cryptography` (OpenSSL), SHA-256 de `hashlib`, et
HChaCha20 est recalculé ici puis validé contre le brouillon XChaCha.

    independant.py --check DOSSIER     recalcule hkdf.txt et argon2id.txt,
                                       ouvre les coffres de coffres.txt
    independant.py --generate DOSSIER  réécrit hkdf.txt et argon2id.txt
                                       (Argon2id par la référence C `argon2`,
                                       recoupée par `cryptography`)

Tout ce qui est manipulé ici est VECTEUR DE TEST, aucune clé réelle.
"""

import hashlib
import struct
import subprocess
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:
    sys.exit("independant.py : la bibliothèque Python `cryptography` (≥ 44) est requise")


def fail(message):
    sys.exit(f"independant.py : {message}")


# ------------------------------------------------------------ primitives


def hkdf512(salt, ikm, info, length=32):
    return HKDF(algorithm=hashes.SHA512(), length=length, salt=salt, info=info).derive(ikm)


def argon2id(password, salt, m_kib, t, p):
    return Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m_kib).derive(password)


MASK = 0xFFFFFFFF


def _rotl(v, n):
    return ((v << n) & MASK) | (v >> (32 - n))


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = _rotl(s[b] ^ s[c], 7)


def hchacha20(key, nonce16):
    """draft-irtf-cfrg-xchacha-03 §2.2 : 20 tours de ChaCha sans l'addition
    finale, mots 0 à 3 et 12 à 15."""
    s = list(struct.unpack("<4I", b"expand 32-byte k"))
    s += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12)
        _quarter(s, 1, 5, 9, 13)
        _quarter(s, 2, 6, 10, 14)
        _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15)
        _quarter(s, 1, 6, 11, 12)
        _quarter(s, 2, 7, 8, 13)
        _quarter(s, 3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xopen(key, nonce24, aad, sealed):
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).decrypt(b"\0\0\0\0" + nonce24[16:], sealed, aad)


def xseal(key, nonce24, aad, plain):
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).encrypt(b"\0\0\0\0" + nonce24[16:], plain, aad)


def self_test():
    """Brouillon XChaCha, annexe A.3.1 : valide HChaCha20 et l'assemblage."""
    key = bytes(range(0x80, 0xA0))
    nonce = bytes(range(0x40, 0x58))
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plain = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you only "
        b"one tip for the future, sunscreen would be it."
    )
    expected = bytes.fromhex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"
    )
    if xseal(key, nonce, aad, plain) != expected:
        fail("HChaCha20 ou XChaCha20-Poly1305 faux sur le vecteur A.3.1")


# ------------------------------------------------------------ fichiers de vecteurs


def read_records(path):
    """Blocs `clé = valeur` séparés par des lignes vides ; `#` commente."""
    blocks, block = [], []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            continue
        if not line.strip():
            if block:
                blocks.append(block)
            block = []
            continue
        key, _, value = line.partition(" = ")
        block.append((key, value))
    if block:
        blocks.append(block)
    return blocks


def le16(v):
    return struct.pack("<H", v)


def hkdf_cases():
    """Dérivations d'Obsidienne (format §3) sur des entrées de test."""
    uuid = bytes(range(0x10, 0x20))
    vsk = bytes(range(0x20, 0x40))
    r = bytes(range(0x40, 0x60))
    vk = bytes(range(0x60, 0x80))
    rk = bytes(range(0x80, 0xA0))
    return [
        ("vwk ordinaire", uuid, vsk, b"obsidienne.vwk.v1" + le16(0)),
        ("vwk renforce", uuid, vsk + r, b"obsidienne.vwk.v1" + le16(1)),
        ("vwk recuperation", uuid, vsk + r, b"obsidienne.vwk.v1" + le16(3)),
        ("rwk", uuid, vsk + rk, b"obsidienne.recovery.v1"),
        ("k_cat", uuid, vk, b"obsidienne.catalogue.v1"),
        ("k_wrap", uuid, vk, b"obsidienne.entry-key.v1"),
        ("k_exp", uuid, r, b"obsidienne.export.v1"),
        ("sel vide", b"", vsk, b""),
    ]


ARGON2_CASES = [
    # nom, phrase, sel (16 octets), m (Kio), t, p
    ("minimum p1", b"vecteur de test 1", b"sel de test 0001", 65536, 3, 1),
    ("minimum p4", b"vecteur de test 1", b"sel de test 0001", 65536, 3, 4),
    ("accents", "phrase de test é ü 語".encode(), b"sel de test 0002", 65536, 4, 2),
    ("defaut", b"vecteur de test 2", b"sel de test 0003", 262144, 3, 4),
]


def reference_c(password, salt, m, t, p):
    out = subprocess.run(
        ["argon2", salt, "-id", "-t", str(t), "-k", str(m), "-p", str(p), "-l", "32", "-r"],
        input=password,
        capture_output=True,
        check=True,
    )
    return bytes.fromhex(out.stdout.decode().strip())


def generate(folder):
    lines = ["# HKDF-SHA-512, L = 32, calculé par `cryptography` (OpenSSL). VECTEURS DE TEST."]
    for name, salt, ikm, info in hkdf_cases():
        lines += [
            "",
            f"nom = {name}",
            f"sel = {salt.hex()}",
            f"ikm = {ikm.hex()}",
            f"info = {info.hex()}",
            f"okm = {hkdf512(salt, ikm, info).hex()}",
        ]
    (folder / "hkdf.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    lines = [
        "# Argon2id v0x13, L = 32, calculé par la référence C (`argon2`) et recoupé",
        "# par `cryptography`. VECTEURS DE TEST.",
    ]
    for name, password, salt, m, t, p in ARGON2_CASES:
        c = reference_c(password, salt, m, t, p)
        if c != argon2id(password, salt, m, t, p):
            fail(f"argon2id {name} : la référence C et `cryptography` divergent")
        lines += [
            "",
            f"nom = {name}",
            f"phrase = {password.hex()}",
            f"sel = {salt.hex()}",
            f"m = {m}",
            f"t = {t}",
            f"p = {p}",
            f"sortie = {c.hex()}",
        ]
    (folder / "argon2id.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def check_hkdf(folder):
    blocks = read_records(folder / "hkdf.txt")
    if len(blocks) != len(hkdf_cases()):
        fail("hkdf.txt : nombre de cas inattendu")
    for block in blocks:
        b = dict(block)
        okm = hkdf512(bytes.fromhex(b["sel"]), bytes.fromhex(b["ikm"]), bytes.fromhex(b["info"]))
        if okm.hex() != b["okm"]:
            fail(f"hkdf.txt : {b['nom']} faux")
    return len(blocks)


def check_argon2(folder):
    blocks = read_records(folder / "argon2id.txt")
    for block in blocks:
        b = dict(block)
        out = argon2id(
            bytes.fromhex(b["phrase"]), bytes.fromhex(b["sel"]), int(b["m"]), int(b["t"]), int(b["p"])
        )
        if out.hex() != b["sortie"]:
            fail(f"argon2id.txt : {b['nom']} faux")
    return len(blocks)


# ------------------------------------------------------------ lecteur du format v1


def u16(b, at):
    return struct.unpack_from("<H", b, at)[0]


def u32(b, at):
    return struct.unpack_from("<I", b, at)[0]


def u64(b, at):
    return struct.unpack_from("<Q", b, at)[0]


def unpad(plain):
    n = u32(plain, 0)
    expected = max(256, -(-(4 + n) // 256) * 256)
    if len(plain) != expected or any(plain[4 + n :]):
        fail("remplissage non canonique")
    return plain[4 : 4 + n]


def sections(body, wide):
    """Sections `LE16 étiquette ‖ longueur ‖ valeur` (longueur LE32 si
    `wide`, LE16 sinon), étiquettes strictement croissantes."""
    out, at, last = {}, 0, 0
    size = 4 if wide else 2
    while at < len(body):
        tag = u16(body, at)
        n = u32(body, at + 2) if wide else u16(body, at + 2)
        value = body[at + 2 + size : at + 2 + size + n]
        if tag <= last or len(value) != n:
            fail("sections mal formées")
        out[tag], last, at = value, tag, at + 2 + size + n
    return out


def open_vault(block):
    b = {}
    entries = []
    for key, value in block:
        if key == "entree":
            entries.append(bytes.fromhex(value))
        else:
            b[key] = value
    head = bytes.fromhex(b["head"])
    vsk = bytes.fromhex(b["vsk"])
    if head[0:8] != b"OBSIDIEN" or u16(head, 8) != 1:
        fail("magique ou version")
    flags = u16(head, 10)
    uuid = head[16:32]
    w = head[0:32] + head[40:80]
    r = b""
    if flags & 1:
        r = argon2id(bytes.fromhex(b["phrase"]), head[64:80], u32(head, 40), u32(head, 44), u32(head, 48))
    vwk = hkdf512(uuid, vsk + r, b"obsidienne.vwk.v1" + le16(flags))
    vk = xopen(vwk, head[80:104], b"OBSVKWRP" + w, head[104:152])
    if vk.hex() != b["vk"]:
        fail(f"{b['coffre']} : VK différente")
    if flags & 2:
        rk = bytes.fromhex(b["rk"])
        rwk = hkdf512(uuid, vsk + rk, b"obsidienne.recovery.v1")
        if xopen(rwk, head[152:176], b"OBSRECOV" + w, head[176:224]) != vk:
            fail(f"{b['coffre']} : récupération")
    elif any(head[152:224]):
        fail("emplacement de récupération non nul")
    k_cat = hkdf512(uuid, vk, b"obsidienne.catalogue.v1")
    k_wrap = hkdf512(uuid, vk, b"obsidienne.entry-key.v1")
    if len(head) != 252 + u32(head, 248):
        fail("longueur du catalogue")
    cat = unpad(xopen(k_cat, head[224:248], head[0:252], head[252:]))
    count, at, seen = u32(cat, 8), 12, []
    if len(entries) != count:
        fail("nombre d'entrées")
    for file in entries:
        rid, version = cat[at : at + 16], u64(cat, at + 16)
        digest, ek_nonce, ek_sealed = cat[at + 24 : at + 56], cat[at + 56 : at + 80], cat[at + 80 : at + 128]
        meta_len = u32(cat, at + 148)
        meta = sections(cat[at + 152 : at + 152 + meta_len], wide=False)
        at += 152 + meta_len
        seen.append(meta[1].decode())
        if 2 in meta:
            seen.append(meta[2].decode())
        if 3 in meta:
            links, k = meta[3], 2
            for _ in range(u16(links, 0)):
                n = links[k + 1]
                seen.append(links[k + 2 : k + 2 + n].decode())
                k += 2 + n
        if hashlib.sha256(file).digest() != digest:
            fail("empreinte d'entrée")
        if file[0:8] != b"OBSENTRY" or file[16:32] != uuid or file[32:48] != rid or u64(file, 48) != version:
            fail("en-tête d'entrée")
        ek = xopen(k_wrap, ek_nonce, b"OBSEKWRP" + uuid + rid + struct.pack("<Q", version), ek_sealed)
        if len(file) != 84 + u32(file, 80):
            fail("longueur du corps")
        body = sections(unpad(xopen(ek, file[56:80], file[0:84], file[84:])), wide=True)
        seen += [body[t].decode() for t in (1, 2) if t in body]
    if at != len(cat):
        fail("octets après le catalogue")
    return seen


EXPECTED = [
    "Courrier de test",
    "alice.test",
    "org.exemple.courrier",
    "mot de passe de demonstration 1",
    "Banque de test",
    "https://banque.exemple.org",
    "mot de passe de demonstration 2",
    "Note de test",
    "contenu de la note de demonstration",
]


def check_vaults(folder):
    blocks = read_records(folder / "coffres.txt")
    names = [dict(b)["coffre"] for b in blocks]
    if names != ["ordinaire", "renforce", "recuperation"]:
        fail(f"coffres.txt : coffres {names}")
    for block in blocks:
        seen = open_vault(block)
        if seen != EXPECTED:
            fail(f"{dict(block)['coffre']} : contenu {seen}")
    return len(blocks)


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("--check", "--generate"):
        fail("usage : independant.py --check|--generate DOSSIER")
    folder = Path(sys.argv[2])
    self_test()
    if sys.argv[1] == "--generate":
        generate(folder)
    h, a, v = check_hkdf(folder), check_argon2(folder), check_vaults(folder)
    print(f"vecteurs recoupés : {h} HKDF, {a} Argon2id, {v} coffres ouverts indépendamment")


if __name__ == "__main__":
    main()
