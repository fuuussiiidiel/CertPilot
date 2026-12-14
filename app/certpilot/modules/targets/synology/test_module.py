"""Tests für das Zielmodul Synology DSM.

Statt einer echten NAS wird FakeDsm verwendet: ein kleiner Nachbau der
Zertifikatsverwaltung mit den Antworten, die DSM 7.4 auf die Aufrufe gibt.
"""

import copy

import pytest

from certpilot.modules.base import ModuleContext, ModuleKind
from certpilot.modules.registry import get_registry
from certpilot.modules.targets.synology.dsm import DsmError
from certpilot.modules.targets.synology.module import DESC_PREFIX, Module
from certpilot.testing import TlsTestServer, make_test_bundle


def svc(name: str, service: str, subscriber: str = "system") -> dict:
    return {"display_name": name, "isPkg": False, "owner": "root", "service": service, "subscriber": subscriber}


DSM = svc("DSM Desktop Service", "default", "system")
FTPS = svc("FTPS", "ftpd", "smbftpd")
WEBDAV = svc("WebDAV", "webdav", "webdav")


class FakeDsm:
    served_fingerprint = "AB" * 32
    trust = "bekannter Fingerprint"
    new_fingerprint = False

    def __init__(self):
        self.next = 1
        self.certs = [
            {"id": "old111", "desc": "Wildcard example.org", "is_default": True,
             "subject": {"common_name": "*.example.org"}, "services": [copy.deepcopy(DSM), copy.deepcopy(WEBDAV)]},
            {"id": "syn222", "desc": "", "is_default": False,
             "subject": {"common_name": "synology"}, "services": [copy.deepcopy(FTPS)]},
        ]
        self.log: list[str] = []
        self.imported: list[dict] = []
        self.fail_set_default = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.log.append("logout")

    def _get(self, cert_id):
        return next((c for c in self.certs if c["id"] == cert_id), None)

    def list_certs(self):
        self.log.append("list")
        return copy.deepcopy(self.certs)

    def import_cert(self, key_pem, cert_pem, chain_pem, desc, as_default):
        assert "PRIVATE KEY" in key_pem and "CERTIFICATE" in cert_pem
        new_id = f"new{self.next:03d}"
        self.next += 1
        if as_default:
            for cert in self.certs:
                cert["is_default"] = False
        self.certs.append({"id": new_id, "desc": desc, "is_default": as_default,
                           "subject": {"common_name": "*.example.org"}, "services": []})
        self.imported.append({"desc": desc, "chain": chain_pem, "as_default": as_default})
        self.log.append(f"import {desc}")
        return new_id

    def set_services(self, moves):
        for move in moves:
            old, new = self._get(move["old_id"]), self._get(move["id"])
            if old is None or new is None or move["service"] not in old["services"]:
                raise DsmError("SYNO.Core.Certificate.Service set: Fehlercode 5512")
            old["services"].remove(move["service"])
            new["services"].append(move["service"])
            self.log.append(f"move {move['service']['display_name']} {move['old_id']}->{move['id']}")
        return {"restart_httpd": True}

    def delete_certs(self, ids):
        for cert_id in ids:
            self.certs.remove(self._get(cert_id))
            self.log.append(f"delete {cert_id}")

    def set_default(self, cert_id, desc):
        if self.fail_set_default:
            raise DsmError("SYNO.Core.Certificate.CRT set: Fehlercode 103")
        for cert in self.certs:
            cert["is_default"] = cert["id"] == cert_id
        self.log.append(f"default {cert_id}")


@pytest.fixture
def nas(monkeypatch):
    fake = FakeDsm()
    monkeypatch.setattr(Module, "connect", lambda self, learn=False: fake)
    return fake


def make_module(tmp_path, **config):
    values = {"host": "192.0.2.10", "port": 5001, "username": "certpilot", "password": "geheim"} | config
    return Module(Module.Config(**values), ModuleContext("NAS", tmp_path))


def assignment(**values):
    return Module.Assignment(**({"verify_tls": False} | values))


def services_of(fake, cert_id):
    return [s["display_name"] for s in fake._get(cert_id)["services"]]


def test_registry_and_fields():
    module = get_registry().get(ModuleKind.TARGET, "synology")
    assert module is Module and module.kind == ModuleKind.TARGET
    assert {"password", "otp_secret"} <= {n for n, f in Module.Config.model_fields.items()
                                          if (f.json_schema_extra or {}).get("secret")}
    defaults = Module.Assignment()
    assert defaults.as_default and defaults.verify_tls and defaults.source == ""


def test_deploy_replaces_default_certificate(tmp_path, nas):
    bundle = make_test_bundle()
    result = make_module(tmp_path).deploy(bundle, assignment())
    assert result.ok, result.message
    new = nas.certs[-1]
    assert new["desc"] == (f"{DESC_PREFIX}*.example.org bis {bundle.not_after:%Y-%m-%d} "
                           f"({bundle.fingerprint_sha256[:8]})")
    assert new["is_default"] and services_of(nas, new["id"]) == ["DSM Desktop Service", "WebDAV"]
    assert nas.imported[0]["chain"] == bundle.chain_pem
    assert services_of(nas, "syn222") == ["FTPS"]  # fremdes Zertifikat bleibt unangetastet
    assert nas._get("old111") is not None  # fremdes Zertifikat wird nie gelöscht
    assert result.backup["imported"] == new["id"]
    assert result.backup["old_default"] == {"id": "old111", "desc": "Wildcard example.org"}
    assert len(result.backup["moves"]) == 2
    assert "DSM startet den Webserver neu" in result.details
    # neuer Fingerprint wird für spätere Verbindungen gemerkt
    assert bundle.fingerprint_sha256.upper() in make_module(tmp_path).trusted_fingerprints()


def test_deploy_is_idempotent(tmp_path, nas):
    bundle = make_test_bundle()
    module = make_module(tmp_path)
    assert module.deploy(bundle, assignment()).ok
    count = len(nas.certs)
    again = module.deploy(bundle, assignment())
    assert again.ok and len(nas.certs) == count
    assert any("schon vorhanden" in d for d in again.details)
    assert len([entry for entry in nas.log if entry.startswith("import")]) == 1


def test_renewal_moves_from_previous_and_removes_older(tmp_path, nas):
    module = make_module(tmp_path)
    first, second, third = (make_test_bundle(days=d) for d in (30, 60, 90))
    assert module.deploy(first, assignment()).ok
    first_id = nas.certs[-1]["id"]
    assert module.deploy(second, assignment()).ok
    second_id = nas.certs[-1]["id"]
    assert services_of(nas, second_id) == ["DSM Desktop Service", "WebDAV"]
    assert nas._get(first_id) is not None  # das direkt vorherige bleibt für den Rücksprung
    assert module.deploy(third, assignment()).ok
    assert nas._get(first_id) is None  # älteres ohne Dienste wird gelöscht
    assert nas._get(second_id) is not None
    assert services_of(nas, nas.certs[-1]["id"]) == ["DSM Desktop Service", "WebDAV"]


def test_same_day_reissue_is_imported_again(tmp_path, nas):
    """Gleicher Name und gleiches Ablaufdatum, anderes Zertifikat: wird neu importiert (B7)."""
    module = make_module(tmp_path)
    first, second = make_test_bundle(), make_test_bundle()
    assert f"{first.not_after:%Y-%m-%d}" == f"{second.not_after:%Y-%m-%d}"
    assert module.deploy(first, assignment()).ok
    first_id = nas.certs[-1]["id"]
    assert module.deploy(second, assignment()).ok
    second_id = nas.certs[-1]["id"]
    assert second_id != first_id
    assert services_of(nas, second_id) == ["DSM Desktop Service", "WebDAV"]
    assert len([entry for entry in nas.log if entry.startswith("import")]) == 2


def test_old_description_without_fingerprint_is_own(tmp_path, nas):
    """Beschreibungen älterer Versionen (ohne Fingerabdruck) gelten weiter als eigene."""
    nas.certs.append({"id": "alt333", "desc": f"{DESC_PREFIX}*.example.org bis 2020-01-01", "is_default": False,
                      "subject": {"common_name": "*.example.org"}, "services": []})
    module = make_module(tmp_path)
    assert module.deploy(make_test_bundle(days=30), assignment()).ok
    assert module.deploy(make_test_bundle(days=60), assignment()).ok
    assert nas._get("alt333") is None  # altes eigenes Zertifikat ohne Dienste wurde aufgeräumt


def test_service_filter_and_named_source(tmp_path, nas):
    result = make_module(tmp_path).deploy(make_test_bundle(), assignment(
        source="Wildcard example.org", services="dsm desktop service", as_default=False))
    assert result.ok, result.message
    new_id = nas.certs[-1]["id"]
    assert services_of(nas, new_id) == ["DSM Desktop Service"]
    assert services_of(nas, "old111") == ["WebDAV"]
    assert nas._get("old111")["is_default"] and "old_default" not in result.backup


def test_unknown_service_is_reported(tmp_path, nas):
    result = make_module(tmp_path).deploy(make_test_bundle(), assignment(services="FTPS, Gibtsnicht",
                                                                         source="", as_default=True))
    assert result.ok
    assert any("Gibtsnicht" in d and "Vorhanden" in d for d in result.details)


def test_unknown_source_fails_before_import(tmp_path, nas):
    result = make_module(tmp_path).deploy(make_test_bundle(), assignment(source="Gibt es nicht"))
    assert not result.ok and "Gibt es nicht" in result.message and "Wildcard example.org" in result.message
    assert not nas.imported


def test_no_service_and_not_default_fails_with_backup(tmp_path, nas):
    result = make_module(tmp_path).deploy(make_test_bundle(), assignment(services="Gibtsnicht", as_default=False))
    assert not result.ok and "keinen Dienst" in result.message
    assert result.backup["imported"]  # Kern springt zurück und löscht das importierte Zertifikat
    rollback = make_module(tmp_path).rollback(result.backup, assignment())
    assert rollback.ok and len(nas.certs) == 2


def test_dry_run_changes_nothing(tmp_path, nas):
    before = copy.deepcopy(nas.certs)
    result = make_module(tmp_path).deploy(make_test_bundle(), assignment(), dry_run=True)
    assert result.ok and nas.certs == before
    assert any("würde Zertifikat" in d for d in result.details)
    assert any("würde DSM Desktop Service" in d for d in result.details)


def test_rollback_restores_services_and_default(tmp_path, nas):
    module = make_module(tmp_path)
    before = copy.deepcopy(nas.certs)
    result = module.deploy(make_test_bundle(), assignment())
    rollback = module.rollback(result.backup, assignment())
    assert rollback.ok, rollback.message
    assert sorted(nas.certs, key=lambda c: c["id"]) == sorted(before, key=lambda c: c["id"])


def test_rollback_is_best_effort(tmp_path, nas):
    module = make_module(tmp_path)
    result = module.deploy(make_test_bundle(), assignment())
    nas.fail_set_default = True
    rollback = module.rollback(result.backup, assignment())
    assert not rollback.ok and "Standardzertifikat nicht zurückgesetzt" in rollback.message
    assert services_of(nas, "old111") == ["DSM Desktop Service", "WebDAV"]  # Dienste trotzdem zurück
    assert any("bleibt" in d for d in rollback.details)  # neues Zertifikat ist noch Standard


def test_verify_checks_assignment_and_tls(tmp_path, nas):
    bundle = make_test_bundle()
    module = make_module(tmp_path)
    assert module.deploy(bundle, assignment()).ok
    assert module.verify(bundle, assignment()).ok
    server = TlsTestServer(bundle, tmp_path)
    try:
        ok = module.verify(bundle, assignment(verify_tls=True, verify_host="127.0.0.1", verify_port=server.port))
        assert ok.ok, ok.message
    finally:
        server.close()


def test_verify_detects_service_on_old_certificate(tmp_path, nas):
    bundle = make_test_bundle()
    module = make_module(tmp_path)
    chosen = assignment(source="Wildcard example.org", as_default=False)
    assert module.deploy(bundle, chosen).ok
    new_id = nas.certs[-1]["id"]
    nas.set_services([{"service": WEBDAV, "old_id": new_id, "id": "old111"}])  # von Hand zurückgehängt
    failed = module.verify(bundle, chosen)
    assert not failed.ok and "WebDAV" in failed.message


def test_verify_missing_certificate(tmp_path, nas):
    result = make_module(tmp_path).verify(make_test_bundle(), assignment())
    assert not result.ok and "nicht auf der NAS" in result.message


def test_cleanup_removes_only_unused_own(tmp_path, nas):
    module = make_module(tmp_path)
    first, second = make_test_bundle(days=30), make_test_bundle(days=60)
    module.deploy(first, assignment())
    module.deploy(second, assignment())
    result = module.cleanup(second, assignment())
    assert result.ok and "1 ungenutzte" in result.message
    assert [c["id"] for c in nas.certs if c["desc"].startswith(DESC_PREFIX)] == [nas.certs[-1]["id"]]
    assert any("bleibt" in d for d in result.details)
    assert nas._get("old111") and nas._get("syn222")


def test_connection_test_lists_certificates(tmp_path, nas):
    result = make_module(tmp_path).test_connection()
    assert result.ok
    assert any("Wildcard example.org" in d and "(Standard)" in d and "WebDAV" in d for d in result.details)
    assert any("FTPS" in d for d in result.details)


def test_errors_are_reported(tmp_path, monkeypatch):
    def broken(self, learn=False):
        raise DsmError("SYNO.API.Auth login: Benutzername oder Passwort falsch. (Fehlercode 400)")

    monkeypatch.setattr(Module, "connect", broken)
    module = make_module(tmp_path)
    assert "Fehlercode 400" in module.test_connection().message
    assert not module.deploy(make_test_bundle(), assignment()).ok
    assert not module.rollback({"moves": []}, assignment()).ok
