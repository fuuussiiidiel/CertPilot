"""Die Adresse für die TLS-Prüfung darf auch als URL oder „Name:Port“ eingetragen sein."""

import pytest

from certpilot.modules.common.tls import check_served_certificate, split_address
from certpilot.testing import TlsTestServer, make_test_bundle


@pytest.mark.parametrize("host, port, expected", [
    ("app.example.org", 443, ("app.example.org", 443)),
    ("https://app.example.org", 8443, ("app.example.org", 8443)),
    ("https://app.example.org:8443/", 443, ("app.example.org", 8443)),
    ("https://app.example.org/cmis/browser", 443, ("app.example.org", 443)),
    ("app.example.org:8443", 443, ("app.example.org", 8443)),
    (" app.example.org/ ", 443, ("app.example.org", 443)),
    ("192.0.2.30", 25, ("192.0.2.30", 25)),
    ("2001:db8::1", 443, ("2001:db8::1", 443)),
    ("https://[2001:db8::1]:8443", 443, ("2001:db8::1", 8443)),
    ("app.example.org:abc", 443, ("app.example.org", 443)),
])
def test_adresse_zerlegen(host, port, expected):
    assert split_address(host, port) == expected


def test_pruefung_mit_url(tmp_path):
    bundle = make_test_bundle(("*.example.org",))
    server = TlsTestServer(bundle, tmp_path)
    try:
        result = check_served_certificate(f"https://127.0.0.1:{server.port}/", 1, bundle.fingerprint_sha256,
                                          "app.example.org", attempts=1)
    finally:
        server.close()
    assert result.ok, result.message
