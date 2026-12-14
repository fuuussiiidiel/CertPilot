"""PEM-Formate (Text, Base64 mit BEGIN/END-Zeilen). Üblich für Linux-Dienste."""

from certpilot.core.formats import Format, register

register(Format(
    id="pem_einzeln",
    name="PEM: Zertifikat, Kette und Schlüssel einzeln",
    description="Drei Dateien: cert.pem, chain.pem, privkey.pem (z. B. Apache mit SSLCertificateChainFile).",
    render=lambda b, o: {
        "cert.pem": b.cert_pem.encode(),
        "chain.pem": b.chain_pem.encode(),
        "privkey.pem": b.key_pem.encode(),
    },
))

register(Format(
    id="pem_fullchain",
    name="PEM: Zertifikat mit Kette + Schlüssel",
    description="Zwei Dateien: fullchain.pem (Zertifikat + Kette) und privkey.pem (z. B. nginx, Apache ab 2.4.8).",
    render=lambda b, o: {
        "fullchain.pem": b.fullchain_pem.encode(),
        "privkey.pem": b.key_pem.encode(),
    },
))

register(Format(
    id="pem_kombiniert",
    name="PEM: alles in einer Datei",
    description="Eine Datei combined.pem mit Schlüssel, Zertifikat und Kette (z. B. HAProxy, manche Appliances).",
    render=lambda b, o: {
        "combined.pem": (b.key_pem.rstrip("\n") + "\n" + b.fullchain_pem).encode(),
    },
))
