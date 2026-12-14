from certpilot.settings import Settings


def test_database_url_wird_aus_einzelwerten_gebaut():
    s = Settings(postgres_host="db", postgres_user="u", postgres_password="geheim", postgres_db="d")
    url = s.database_url
    assert url.drivername == "postgresql+psycopg"
    assert url.host == "db"
    assert url.username == "u"
    assert url.password == "geheim"
    assert url.database == "d"


def test_passwoerter_erscheinen_nicht_in_der_textdarstellung():
    s = Settings(postgres_password="geheim", CERTPILOT_SECRET_KEY="sehr-geheim")
    assert "geheim" not in repr(s)
    # Auch die URL maskiert das Passwort bei der Ausgabe.
    assert "geheim" not in str(s.database_url)


def test_werte_kommen_aus_umgebungsvariablen(monkeypatch):
    monkeypatch.setenv("POSTGRES_HOST", "datenbank")
    monkeypatch.setenv("CERTPILOT_SECRET_KEY", "k" * 40)
    monkeypatch.setenv("CERTPILOT_DATA_DIR", "/anderswo")
    s = Settings()
    assert s.postgres_host == "datenbank"
    assert s.secret_key.get_secret_value() == "k" * 40
    assert str(s.data_dir) == "/anderswo"
