import json
import subprocess

import httpx
import pytest

from devdoctor import DependencyDoctor, DevDoctor, Permissions, SecurityDoctor, Status
from devdoctor.modules import dependencies, security
from devdoctor.utils.process import executable


def test_git_detects_tracked_ignored_file(project):
    root = project(**{".gitignore": ".env\n", ".env": "PASSWORD=inert-test-data"})
    binary = executable("git", root)
    if binary is None:
        pytest.skip("Git is unavailable")
    subprocess.run([binary, "init", "-q", str(root)], check=True, capture_output=True)
    subprocess.run([binary, "-C", str(root), "add", "-f", ".env"], check=True, capture_output=True)
    result = SecurityDoctor(root).check()
    assert any(
        item.rule_id == "SEC013" and item.file_path == ".env" and not item.fix_available
        for item in result.findings
    )
    assert not any(item.rule_id == "SEC014" for item in result.findings)


def test_bandit_sanitizes_external_output(project, monkeypatch):
    root = project(**{"code.py": "import os\n"})
    payload = {
        "results": [
            {
                "filename": str(root / "code.py"),
                "test_id": "B105",
                "code": "never-use-raw-code",
                "issue_severity": "HIGH",
                "issue_confidence": "MEDIUM",
                "line_number": 1,
            }
        ],
        "errors": ["omitted"],
    }
    captured = []

    def fixture(args, *rest, **kwargs):
        captured.append(args)
        return json.dumps(payload).encode()

    monkeypatch.setattr(security, "capture", fixture)
    result = SecurityDoctor(root, permissions=Permissions(local_tools=True)).check()
    finding = next(item for item in result.findings if item.rule_id == "BANDIT-B105")
    assert finding.file_path == "code.py" and finding.confidence == 0.65
    assert "never-use-raw-code" not in str(result.to_dict())
    assert captured[0][-1] == str(root / "code.py")
    assert "Bandit skipped some inputs" in {item.title for item in result.findings}

    payload.update(results=[], errors=[])
    result = SecurityDoctor(root, permissions=Permissions(local_tools=True)).check()
    assert any(item.rule_id == "SEC015" and item.status == Status.PASS for item in result.findings)


def test_public_comparison_and_audit_are_allowlisted_and_cached(project, monkeypatch):
    root = project(
        **{
            "devdoctor.toml": """
[dependencies]
outdated_packages = ["packaging", "nonexistent-fixture"]
audit_packages = ["packaging", "pytest", "nonexistent-fixture"]
""",
            "requirements.txt": "packaging\nprivate-package @ https://user:password@example.invalid/version.whl\n",
        }
    )
    actual = httpx.Client
    requests = []
    audited = []

    def handle(request):
        requests.append(request)
        return httpx.Response(200, json={"info": {"version": "900.0"}})

    def tool(args, *rest, **kwargs):
        from pathlib import Path

        audited.append(Path(args[-1]).read_text())
        return json.dumps(
            {
                "dependencies": [
                    {"name": "packaging", "vulns": [{"id": "CVE-2026-9999"}]},
                    {"name": "pytest", "skip_reason": "private reason", "vulns": []},
                    {"name": "spurious", "vulns": [{"id": "should-not-report"}]},
                ]
            }
        ).encode()

    monkeypatch.setattr(
        dependencies.httpx,
        "Client",
        lambda **kwargs: actual(transport=httpx.MockTransport(handle), **kwargs),
    )
    monkeypatch.setattr(dependencies, "capture", tool)
    result = DevDoctor(root, permissions=Permissions(network=True, local_tools=True)).scan()
    assert len(audited) == 1
    assert audited[0].startswith("packaging==")
    assert "pytest==" in audited[0] and "private-package" not in audited[0]
    assert [request.url.path for request in requests] == ["/pypi/packaging/json"]
    titles = {item.title for item in result.findings}
    assert "Newer public release exists for packaging" in titles
    assert any("CVE-2026-9999" in title for title in titles)
    assert "private reason" not in str(result.to_dict())
    assert "user:password" not in str(result.to_dict())


def test_audit_missing_tool_and_public_name_validation(project, monkeypatch):
    from devdoctor.core.exceptions import OperationError

    root = project(**{"devdoctor.toml": '[dependencies]\naudit_packages=["packaging"]\n'})

    def unavailable(*args, **kwargs):
        raise OperationError("tool failed")

    monkeypatch.setattr(dependencies, "capture", unavailable)
    result = DependencyDoctor(root, permissions=Permissions(network=True, local_tools=True)).check()
    assert any(item.title == "Dependency audit did not complete" for item in result.findings)
    project(
        **{"devdoctor.toml": '[dependencies]\naudit_packages=["https://secret.example.invalid"]\n'}
    )
    assert DependencyDoctor(root).check().findings[0].rule_id == "CORE002"
