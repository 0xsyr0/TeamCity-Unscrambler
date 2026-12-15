#!/usr/bin/env python3
"""TeamCity secure-value decryptor (modern "unscrambler").

TeamCity stores secure values (VCS passwords, password-type build parameters,
tokens) in its XML configuration as  zxx<hex> : the hex is 3DES (DES-EDE3, ECB)
under a hardcoded static key, with PKCS7 padding. Read access to the TeamCity
Data Directory (or a project export) is enough to recover all of them.

Usage:
  teamcity-unscrambler.py 'zxx52eaeefe22fee6614a13c8546d3e28f2'
  teamcity-unscrambler.py config.xml [more.xml ...]   # scan files for zxx values
"""

import re
import sys
from pathlib import Path

from Crypto.Cipher import DES3  # pycryptodome

STATIC_KEY = bytes.fromhex("3d160b396e59ecff00637f883714f70b0b2d47a7158d3643")
TOKEN = re.compile(r"zxx(?:[0-9a-fA-F]{2})+")

def decrypt(token: str) -> str:
    if not token.startswith("zxx"):
        raise ValueError(f"not a TeamCity secure value: {token!r}")
    ct = bytes.fromhex(token[3:])  # strip exactly one "zxx" prefix (lstrip would over-strip)
    pt = DES3.new(STATIC_KEY, DES3.MODE_ECB).decrypt(ct)
    pad = pt[-1]
    if not 1 <= pad <= 8 or pt[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid PKCS7 padding (corrupted value?)")
    return pt[:-pad].decode("utf-8")

def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    tokens = []
    for arg in sys.argv[1:]:
        p = Path(arg)
        if p.is_file():
            found = TOKEN.findall(p.read_text(errors="replace"))
            print(f"[*] {p}: {len(found)} secure value(s) found")
            tokens.extend(found)
        else:
            tokens.append(arg)
    rc = 0
    for t in tokens:
        try:
            print(f"{t}\n  -> {decrypt(t)}")
        except Exception as e:
            print(f"{t}\n  !! {e}")
            rc = 1
    return rc

if __name__ == "__main__":
    sys.exit(main())
