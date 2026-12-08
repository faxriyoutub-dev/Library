import asyncio
import logging
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from devdoctor import (
    DevDoctor,
    DoctorModule,
    Finding,
    Permissions,
    RuleDoctor,
    ScanConfig,
    Severity,
    Status,
)
from devdoctor.core.exceptions import ConfigurationError, OperationError
from devdoctor.core.fixes import apply_ignore, plan_ignore
from devdoctor.core.models import ScanResult
from devdoctor.core.registry import PluginRegistry
from devdoctor.reports import render
from devdoctor.utils.process import capture, executable
from devdoctor.utils.safety import checksum, open_regular, project_path, redact


class Sample(DoctorModule):
    name = "sample"

    def inspect(self, context):
        return [self.finding("P1", "Synthetic signal", evidence=context.options.get("message"))]


def test_plugins_require_trust_and_validate_contract(project, monkeypatch):
    from devdoctor.core import registry

    called = Counter()

    def load():
        called["loads"] += 1
        return Sample

    monkeypatch.setattr(registry, "discover", lambda: (SimpleNamespace(name="sample", load=load),))
    root = project(**{"devdoctor.toml": '[sample]\nmessage="plugin options"\n'})
    assert "sample" not in {item.module for item in DevDoctor(root).scan().findings}
    assert not called
    result = DevDoctor(root, permissions=Permissions(trusted_plugins=("sample",))).scan("sample")
    assert result.findings[0].evidence == "plugin options"
    assert called["loads"] == 1
    invalid = DevDoctor(root, permissions=Permissions(trusted_plugins=("missing",))).scan()
    assert invalid.findings[0].rule_id == "PLUGIN001"
    registry_object = PluginRegistry((Sample(),))
    with pytest.raises(ConfigurationError):
        registry_object.register(Sample())

    class Incompatible(Sample):
        api_version = "2"

    class Reserved(Sample):
        name = "all"

    class Uppercase(Sample):
        name = "Uppercase"

    for module in (Incompatible(), Reserved(), Uppercase()):
        with pytest.raises(ConfigurationError):
            PluginRegistry((module,))


def test_run_outcomes_and_async(tmp_path):
    class Incomplete(Sample):
        name = "incomplete"

        async def run(self, context):
            await asyncio.sleep(1)
            return []

    class Failure(Sample):
        name = "failure"

        def inspect(self, context):
            raise RuntimeError("secret-message")

    class Invalid(Sample):
        name = "invalid"

        def inspect(self, context):
            return [Finding("TEST", "another-module", "Invalid metadata")]

    class Rule:
        rule_id = "CHECK"

        def evaluate(self, context):
            return [Finding("CHECK", "rules", "Custom rule")]

    async def verify():
        doctor = DevDoctor(
            tmp_path, config=ScanConfig(timeout=0.1), modules=(Incomplete(), Failure(), Invalid())
        )
        with pytest.raises(ConfigurationError, match="scan_async"):
            doctor.scan()
        result = await doctor.scan_async()
        assert {item.rule_id for item in result.findings} == {"CORE001", "CORE003"}
        assert result.summary()["ERROR"] == 3
        assert "secret-message" not in str(result.to_dict())
        local = RuleDoctor("rules", (Rule(),), tmp_path)
        assert (await local.check_async()).findings[0].rule_id == "CHECK"

    asyncio.run(verify())
    with pytest.raises(ConfigurationError, match="existing directory"):
        DevDoctor(tmp_path / "missing")


@pytest.mark.parametrize(
    "settings",
    [
        "scan = 3",
        "[scan]\nconcurrency = 0",
        "[scan]\nexclude = [1]",
        "[scan]\nunknown = true",
    ],
)
def test_config_validation(project, settings):
    root = project(**{"devdoctor.toml": settings})
    with pytest.raises(ConfigurationError):
        ScanConfig.load(root)


def test_invalid_module_config(project):
    root = project(**{"devdoctor.toml": 'env = "invalid"\n'})
    assert DevDoctor(root).scan("env").findings[0].rule_id == "CORE002"


def test_report_sanitizes_untrusted_text():
    evidence = "password=hidden-value\r\nAuthorization: Bearer abcdef credential=second"
    finding = Finding(
        "TEST",
        "sample",
        "<script>alert()</script>",
        evidence=evidence,
        severity=Severity.HIGH,
        status=Status.WARNING,
        file_path="src/a b.py",
        line_number=4,
    )
    result = ScanResult((finding, Finding("PASS", "sample", "Passed", status=Status.PASS)))
    assert "hidden-value" not in render(result, "json")
    assert "abcdef" not in render(result, "markdown")
    assert "&lt;script&gt;" in render(result, "html")
    assert "src/a%20b.py" in render(result, "sarif")
    assert '"ruleId": "sample/PASS"' not in render(result, "sarif")
    with pytest.raises(ConfigurationError):
        render(result, "pdf")
    for options in ({"file_path": "../outside"}, {"line_number": -1}, {"confidence": 1.2}):
        with pytest.raises(ValueError):
            Finding("BAD", "sample", "Invalid", **options)


def test_ignore_plan_stale_lock_and_exact_bytes(project):
    root = project(**{".env": "secret", ".gitignore": "# comment"})
    plan = plan_ignore(root, DevDoctor(root).scan("security"))
    assert plan is not None
    assert "+/.env" in plan.diff()
    with pytest.raises(OperationError, match="confirmation"):
        apply_ignore(root, plan)
    (root / ".gitignore").write_text("# changed")
    with pytest.raises(OperationError, match="changed"):
        apply_ignore(root, plan, confirm=True)
    lock = root / ".devdoctor/fix.lock"
    lock.touch()
    with pytest.raises(OperationError, match="lock"):
        apply_ignore(root, plan, confirm=True)


def test_path_and_bounded_subprocess(tmp_path):
    with pytest.raises(ConfigurationError):
        project_path(tmp_path, "../outside")
    with pytest.raises(OSError):
        open_regular(tmp_path)
    with pytest.raises(ConfigurationError):
        checksum(Path(__file__), 1)
    assert executable("definitely-no-such-executable", tmp_path) is None
    cmd = [sys.executable, "-I", "-c"]
    assert capture([*cmd, "print('ok')"], 5, 64).strip() == b"ok"
    with pytest.raises(OperationError):
        capture([*cmd, "print('a' * 100000)"], 5, 16)
    with pytest.raises(OperationError):
        capture([*cmd, "raise SystemExit(33)"], 5, 16)
    with pytest.raises(TimeoutError):
        capture([*cmd, "import time; time.sleep(1)"], 0.05, 16)
    assert redact("postgres://user:secret@db/name") == "[REDACTED URL]"


def test_private_http_logging(caplog):
    from devdoctor.utils.privacy import private_diagnostics

    logger = logging.getLogger("httpx")
    with caplog.at_level(logging.INFO):
        with private_diagnostics():
            logger.info("test secret")
        logger.info("normal message")
    assert "test secret" not in caplog.text
    assert "normal message" in caplog.text
