# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 4: the hash of a container's root password (app/shacrypt.py), against constants that this code did not make."""
import ctypes
import ctypes.util
import re

import pytest

from app import shacrypt

# "Unix crypt using SHA-256 and SHA-512", its test vectors for SHA-512: rounds, salt as used (cut at 16, at least 1000 rounds), password, hash
SPECIFICATION = [
    (5000, "saltstring", "Hello world!", "svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"),
    (10000, "saltstringsaltst", "Hello world!", "OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."),
    (5000, "toolongsaltstrin", "This is just a test", "lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"),
    (1400, "anotherlongsalts", "a very much longer text to encrypt.  This one even stretches over morethan one line.",
     "POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1"),
    (77777, "short", "we have a short salt string but not a short password",
     "WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0"),
    (123456, "asaltof16chars..", "a short string", "BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwcelCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1"),
    (1000, "roundstoolow", "the minimum number is still observed", "kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX."),
]
# `openssl passwd -6 -salt <salt> -stdin`, OpenSSL 3.5.5: lengths around the 64 bytes of a digest, and text that is not ASCII
OPENSSL = [
    ("a", "$6$./$T6gtNa5mz8s6lO.LVe18LiF6lyf.4HSa9jx6f440UPBYeM675lwNnnsjaicWglx2GL.63cogcpi4JlRtNQW57."),
    ("password", "$6$abcdefghijklmnop$0aenUFHf897F9u0tURIHOeACWajSuVGa7jgJGyq.DKZm/WXl/IZFvPbneFydBjomEOgM.Sh1m0L3KsS1.H5b//"),
    ("x" * 63, "$6$0123456789ABCDEF$mHDVI/QOmOK3jYDSkia/4z/65HUIw80tAApbXNPmFJhNHhgLjVhNFCdSqns9kJjzyN/fLUKZ3ANJ/CwLSAb7y1"),
    ("x" * 64, "$6$0123456789ABCDEF$orOhnbfjn9fbqbkxDDm.IB0vAtTB7StVUX3zEMUB9pyQ5iM37Nlbt6fkDqadHRkozSlhyzgXscY/2HNHgXJuA."),
    ("x" * 65, "$6$0123456789ABCDEF$qPVTwKunXtkGtwsRoaG7fNFHqCdh8u1dLHuQBg7Z8u1PUFz7cEWMzBjRFRoYS4w.pGcZxZQDZWVkazDpBdTHi."),
    ("x" * 128, "$6$Zz9$85FSOduOiRzcBJRG.QtUZPx032rflHD5hdCllEvdzXXg0/z36vKt3HhEwLOmasZtdfZIlZaKlnArVlgfOd1Bp."),
    ("pässwörd € 密码", "$6$ghijklmnopqrstuv$g95havd0UncgXtFiQSsw/fM6dbw/9DvUoWVlHsS6SMIEfNndySn.kSmZqmbspbVv5EYOnYaqT8/nICr1y1TA80"),
]
WIDE = "\U0001f600"  # four bytes in UTF-8
# pve-container 6.1.30, src/PVE/LXC/Setup/Base.pm:461: what it takes for a hash and not for a password
PROXMOX = re.compile(r"^\$(?:1|2[axy]?|5|6)\$[a-zA-Z0-9./]{1,16}\$[a-zA-Z0-9./]+$")


@pytest.mark.parametrize("rounds,salt,password,want", SPECIFICATION, ids=[v[1] for v in SPECIFICATION])
def test_the_vectors_of_the_specification(rounds, salt, password, want):
    assert shacrypt.digest(password, salt, rounds) == want


@pytest.mark.parametrize("password,want", OPENSSL, ids=[str(len(v[0])) for v in OPENSSL])
def test_what_openssl_makes(password, want):
    assert shacrypt.sha512_crypt(password, want.split("$")[2]) == want


def test_proxmox_takes_every_hash_for_a_hash():
    seen = set()
    for _ in range(300):
        h = shacrypt.sha512_crypt("c4nary-password")
        assert PROXMOX.fullmatch(h) and re.fullmatch(r"\$6\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}", h)
        seen.add(h.split("$")[2])
    assert len(seen) == 300 and set("".join(seen)) == set(shacrypt.ALPHABET)  # a new salt each time, from the whole alphabet
    assert not PROXMOX.fullmatch("$6$rounds=5000$saltstring$abc")  # why there is no rounds= in ours


@pytest.mark.parametrize("salt", ["", "x" * 17, "a$b", "a b", "ä"])
def test_a_bad_salt_is_refused(salt):
    with pytest.raises(ValueError):
        shacrypt.sha512_crypt("password", salt)


def test_the_salt_is_from_the_systems_random_source(monkeypatch):
    asked = []
    monkeypatch.setattr(shacrypt.secrets, "choice", lambda a: asked.append(a) or "x")
    assert shacrypt.sha512_crypt("password").startswith(f"$6${'x' * 16}$") and asked == [shacrypt.ALPHABET] * 16


def test_libcrypt_takes_the_right_password_for_the_longest_hashes():
    """Up to 511 bytes, the hash is good for the library that checks it. The create takes at most 256 (app/lxccreate.py)."""
    name = ctypes.util.find_library("crypt")
    if not name:
        pytest.skip("no libcrypt on this machine")
    crypt = ctypes.CDLL(name).crypt
    crypt.restype = ctypes.c_char_p
    for password in ("x" * 128, "é" * 128, "密" * 128, WIDE * 127):
        want = shacrypt.sha512_crypt(password)
        assert crypt(password.encode(), want.encode()) == want.encode(), len(password.encode())
