"""Ersatz für lego in Tests: legt Dateien so ab wie das echte lego (certificates/<name>.crt usw.).

Wird von tests/conftest.py (Fixture fake_lego) als ausführbares Skript eingerichtet.
Schreibt Aufrufargumente und Umgebung nach <path>/aufruf.json, damit Tests sie prüfen können.
Mit der Umgebungsvariablen FAKE_LEGO_FAIL schlägt es fehl.
"""

import json
import os
import sys
from pathlib import Path


def main(argv):
    args = {"domains": []}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--") and a not in ("--accept-tos",) and i + 1 < len(argv):
            key = a[2:]
            if key == "domains":
                args["domains"].append(argv[i + 1])
            else:
                args[key] = argv[i + 1]
            i += 2
        else:
            i += 1
    path = Path(args["path"])
    (path / "aufruf.json").write_text(json.dumps({"argv": argv, "env": dict(os.environ)}))
    if os.environ.get("FAKE_LEGO_FAIL") == "propagation":
        print("[INFO] [example.org] acme: Waiting for DNS record propagation.")
        print("error: one or more domains had a problem:\n[example.org] propagation: time limit exceeded: "
              "last error: NS dc1.intern.example.:53 returned NXDOMAIN for _acme-challenge.example.org.")
        return 1
    if os.environ.get("FAKE_LEGO_FAIL"):
        print("acme: error: 403 :: urn:ietf:params:acme:error:unauthorized :: Incorrect TXT record")
        return 1
    sys.path.insert(0, os.environ["FAKE_LEGO_APP"])
    from certpilot.testing import make_test_bundle

    bundle = make_test_bundle(tuple(args["domains"]))
    out = path / "certificates"
    out.mkdir(exist_ok=True)
    name = args["domains"][0].replace("*", "_")
    (out / f"{name}.crt").write_text(bundle.fullchain_pem)
    (out / f"{name}.issuer.crt").write_text(bundle.chain_pem)
    (out / f"{name}.key").write_text(bundle.key_pem)
    (out / f"{name}.json").write_text("{}")
    print("[INFO] Server responded with a certificate.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
