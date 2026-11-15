from typing import ClassVar

from typer.testing import CliRunner

from credcheck import cli

runner = CliRunner()


class _Resp:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = payload or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)

    def json(self):
        return self._payload


class _FakeClient:
    seen: ClassVar[list[str]] = []

    def __init__(self, *a, **kw):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, url):
        _FakeClient.seen.append(url)
        if "cveawg" in url:
            credits = [{"lang": "en", "type": "finder", "value": "Test Finder"}]
            return _Resp(200, {"containers": {"cna": {"credits": credits}}})
        return _Resp(404)


def test_help():
    assert runner.invoke(cli.app, ["--help"]).exit_code == 0


def test_hello_takes_positional_cve_id(monkeypatch):
    monkeypatch.setattr(cli.httpx, "Client", _FakeClient)
    _FakeClient.seen.clear()
    r = runner.invoke(cli.app, ["hello", "CVE-2026-4747"])
    assert r.exit_code == 0, r.output
    assert "Test Finder" in r.output
    assert any(u.endswith("/CVE-2026-4747") for u in _FakeClient.seen)
