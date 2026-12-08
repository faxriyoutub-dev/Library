import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from devdoctor import APIDoctor, Permissions, Status
from devdoctor.modules import api


@pytest.fixture
def server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/ready" else 503)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ready":true}')

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as httpd:
        thread = threading.Thread(target=httpd.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{httpd.server_port}"
        finally:
            httpd.shutdown()
            thread.join()


def test_local_http_and_schema(project, server):
    root = project(
        **{
            "devdoctor.toml": f'''
[api]
openapi = "openapi.json"
[[api.endpoints]]
url = "{server}/ready"
json = true
required_headers = ["content-type"]
schema = {{type = "object", required = ["ready"], properties = {{ready = {{type = "boolean"}}}}}}
[[api.endpoints]]
url = "{server}/broken"
[[api.endpoints]]
url = "{server}/ready"
method = "DELETE"
''',
            "openapi.json": json.dumps(
                {
                    "openapi": "3.1.0",
                    "info": {"title": "Example", "version": "0.1"},
                    "paths": {"/ready": {"get": {"responses": {"200": {"description": "Ready"}}}}},
                }
            ),
        }
    )
    offline = APIDoctor(root).check()
    assert "API002" in {item.rule_id for item in offline.findings}
    result = APIDoctor(root, permissions=Permissions(network=True)).check()
    assert {"API000", "API004", "API006", "API008", "API009", "API010"} == {
        item.rule_id for item in result.findings
    }
    assert "1/2 attempted" in result.findings[-1].evidence
    assert server not in json.dumps(result.to_dict())


@pytest.mark.parametrize(("allow", "status"), [(False, Status.SKIPPED), (True, Status.PASS)])
def test_bearer_requires_exact_approved_origin(project, monkeypatch, allow, status):
    actual_client = httpx.AsyncClient
    requests = []

    def handle(request):
        requests.append(request)
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(
        api.httpx,
        "AsyncClient",
        lambda **kwargs: actual_client(transport=httpx.MockTransport(handle), **kwargs),
    )
    monkeypatch.setenv("PRIVATE_TEST_TOKEN", "this-is-test-data")
    root = project(
        **{
            "devdoctor.toml": """
[[api.endpoints]]
url="https://example.test/status"
method="POST"
bearer_env="PRIVATE_TEST_TOKEN"
json=true
"""
        }
    )
    result = APIDoctor(
        root,
        permissions=Permissions(
            network=True,
            unsafe_http=True,
            credential_origins=("https://example.test",) if allow else (),
        ),
    ).check()
    assert result.findings[0].status == status
    assert len(requests) == int(allow)
    if allow:
        assert requests[0].headers["authorization"] == "Bearer this-is-test-data"
    assert "this-is-test-data" not in str(result.to_dict())


def test_api_failure_states(project, monkeypatch):
    actual_client = httpx.AsyncClient

    def handle(request):
        if request.url.path == "/timeout":
            raise httpx.ReadTimeout("private url text")
        if request.url.path == "/huge":
            return httpx.Response(200, content=b"x" * 90000)
        if request.url.path == "/bad":
            return httpx.Response(200, content=b"!bad")
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(
        api.httpx,
        "AsyncClient",
        lambda **kwargs: actual_client(transport=httpx.MockTransport(handle), **kwargs),
    )
    root = project(
        **{
            "devdoctor.toml": """
[scan]
max_input_bytes=1024
[api]
openapi="invalid.json"
[[api.endpoints]]
url="https://example.test/timeout"
[[api.endpoints]]
url="https://example.test/huge"
json=true
[[api.endpoints]]
url="https://example.test/bad"
json=true
[[api.endpoints]]
url="https://example.test/other"
required_headers=["x-required"]
[[api.endpoints]]
url="https://example.test/other"
schema={"$ref"="https://other.test/schema"}
[[api.endpoints]]
url="ftp://example.test/other"
""",
            "invalid.json": "{}",
        }
    )
    result = APIDoctor(root, permissions=Permissions(network=True)).check()
    assert [item.status for item in result.findings] == [
        Status.FAIL,
        Status.FAIL,
        Status.SKIPPED,
        Status.FAIL,
        Status.FAIL,
        Status.ERROR,
        Status.ERROR,
        Status.WARNING,
    ]
    assert "private url text" not in str(result.to_dict())


def test_large_file_work_is_bounded(project):
    from devdoctor import DevDoctor, ScanConfig

    root = project(**{f"sample-{i}.txt": "abcd" for i in range(200)})
    start = time.monotonic()
    result = DevDoctor(root, config=ScanConfig(max_files=32)).scan("files")
    assert any(item.rule_id == "CORE004" for item in result.findings)
    assert len(result.findings) <= 35
    assert time.monotonic() - start < 10
