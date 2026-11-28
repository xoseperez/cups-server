#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Xose Pérez
# SPDX-License-Identifier: BSD-3-Clause
#
# Regenerates the expected credential blobs in expected/ with Basic Station's
# own test CUPS server (pysys/tcutils.py), so the server's normalisation is
# checked against upstream's code rather than against itself.
#
# usage: generate.py <basicstation checkout>
#
# Only needed when a case is added or upstream's normalisation changes; the
# outputs are committed and the tests read them.

import json
import os
import shutil
import sys
import tempfile
import types
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
INPUTS = os.path.join(HERE, "inputs")
EXPECTED = os.path.join(HERE, "expected")
ROUTER = "0016c001ff10a235"

# Each case: which of tcutils' readers builds it, and the input file for each
# part. tcutils reads the CUPS set as trust + crt + key, and the TC set the
# same way, except that without a crt the key file is read as a token.
CASES = {
    "cert": {"via": "cups", "trust": "ca.pem", "crt": "gw.crt", "key": "gw.key"},
    "cert-crlf": {"via": "tc", "trust": "ca.pem", "crt": "gw-crlf.crt", "key": "gw-crlf.key"},
    "chain": {"via": "tc", "trust": "chain.pem", "crt": "gw.crt", "key": "gw.key"},
    "rsa-pkcs8": {"via": "cups", "trust": "ca.pem", "crt": "gw.crt", "key": "rsa-pkcs8.key"},
    "token": {"via": "tc", "trust": "ca.pem", "token": "gw.token"},
    "token-spaces": {"via": "tc", "trust": "ca.pem", "token": "gw-spaces.token"},
    "trust-only": {"via": "tc", "trust": "ca.pem"},
}


def import_tcutils(checkout):
    sys.path.insert(0, os.path.join(checkout, "pysys"))
    # tcutils imports its server frameworks at the top, but the readers used
    # here don't touch them; stand-ins let it load without them installed.
    for name in ("aiohttp", "websockets"):
        try:
            __import__(name)
        except ImportError:
            mod = types.ModuleType(name)
            mod.web = types.SimpleNamespace(Application=object, Response=object)
            sys.modules[name] = mod
            if name == "aiohttp":
                sys.modules["aiohttp.web"] = mod.web
    import tcutils

    return tcutils


def build(tcutils, case):
    work = tempfile.mkdtemp()
    try:
        cups = tcutils.Cups.__new__(tcutils.Cups)  # skips the HTTP server set-up
        cups.homedir = cups.tcdir = work

        def put(name, src):
            if src:
                shutil.copy(os.path.join(INPUTS, src), os.path.join(work, name))

        if case["via"] == "cups":
            put("cups.ca", case["trust"])
            put("cups-router-%s.crt" % ROUTER, case.get("crt"))
            put("cups-router-%s.key" % ROUTER, case.get("key"))
            return cups.readCupsCred(ROUTER, work, "DER")
        put("tc.ca", case["trust"])
        put("tc-router-%s.crt" % ROUTER, case.get("crt"))
        put("tc-router-%s.key" % ROUTER, case.get("key") or case.get("token"))
        return cups.readTcCred(ROUTER, "DER")
    finally:
        shutil.rmtree(work)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: generate.py <basicstation checkout>")
    tcutils = import_tcutils(sys.argv[1])
    os.makedirs(EXPECTED, exist_ok=True)
    index = {}
    for name, case in CASES.items():
        blob = build(tcutils, case)
        with open(os.path.join(EXPECTED, name + ".bin"), "wb") as f:
            f.write(blob)
        parts = {k: v for k, v in case.items() if k != "via"}
        index[name] = {**parts, "len": len(blob), "crc": "%08x" % (zlib.crc32(blob) & 0xFFFFFFFF)}
        print("%-14s %5d bytes  crc %s" % (name, len(blob), index[name]["crc"]))
    with open(os.path.join(EXPECTED, "cases.json"), "w") as f:
        json.dump(index, f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
