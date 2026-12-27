# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 4: the SHA-512 form of crypt(3), `$6$<salt>$<hash>`, for a container's root password. Proxmox gets this string and never the
password: pve-container writes a value of this form to the container's shadow file as it is (src/PVE/LXC/Setup/Base.pm:461-465, 6.1.30).

Written from the specification "Unix crypt using SHA-256 and SHA-512" (Ulrich Drepper, version 0.6, public domain,
https://www.akkadia.org/drepper/SHA-crypt.txt); the numbered steps are that text's. Python 3.13 has no `crypt` module any more.

Always the default of 5000 rounds and no `rounds=` in the string: Proxmox's pattern does not know that form and would take such a hash for a password."""

from __future__ import annotations

import hashlib
import secrets

ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
SALT_LENGTH = 16  # the most that the format has
ROUNDS = 5000


def _sha512(*parts: bytes) -> bytes:
    return hashlib.sha512(b"".join(parts)).digest()


def _stretch(digest: bytes, length: int) -> bytes:
    """`digest` again and again, cut at `length` bytes."""
    return (digest * (length // len(digest) + 1))[:length]


def _base64(digest: bytes) -> str:
    """Step 22: three bytes at a time in the order of the specification (0 21 42, 22 43 1, 44 2 23, ...), low bits first; the last byte alone."""
    groups = [(digest[a], digest[b], digest[c], 4) for a, b, c in
              ((i, (i + 21) % 63, (i + 42) % 63) for i in (n * 22 % 63 for n in range(21)))] + [(0, 0, digest[63], 2)]
    return "".join(ALPHABET[(a << 16 | b << 8 | c) >> 6 * n & 0x3F] for a, b, c, length in groups for n in range(length))


def sha512_crypt(password: str, salt: str | None = None) -> str:
    """`salt`: for the tests; at most 16 characters of ALPHABET."""
    if salt is None:
        salt = "".join(secrets.choice(ALPHABET) for _ in range(SALT_LENGTH))
    if not 1 <= len(salt) <= SALT_LENGTH or not set(salt) <= set(ALPHABET):
        raise ValueError("not a salt")
    return f"$6${salt}${digest(password, salt, ROUNDS)}"


def digest(password: str, salt: str, rounds: int) -> str:
    """The part after the salt. Only the tests give another number of rounds: most vectors of the specification have one."""
    key, s = password.encode(), salt.encode()
    b = _sha512(key, s, key)  # steps 4 to 8
    a = _sha512(key, s, _stretch(b, len(key)), *(b if len(key) >> i & 1 else key for i in range(len(key).bit_length())))  # steps 1 to 3 and 9 to 12
    p = _stretch(_sha512(key * len(key)), len(key))  # steps 13 to 16
    s = _stretch(_sha512(s * (16 + a[0])), len(s))  # steps 17 to 20
    for n in range(rounds):  # step 21
        a = _sha512(p if n % 2 else a, s if n % 3 else b"", p if n % 7 else b"", a if n % 2 else p)
    return _base64(a)
