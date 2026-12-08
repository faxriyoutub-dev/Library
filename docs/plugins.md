# Plugin development

Publish an installed distribution with a factory in `devdoctor.plugins`. A plugin declares a unique lowercase name and API version `1.0`. The registry rejects incompatible versions, duplicates and reserved names.

```toml
[project.entry-points."devdoctor.plugins"]
team = "team_checks:create"
```

```python
from devdoctor import DoctorModule, Finding, ScanContext, Status


class TeamDoctor(DoctorModule):
    name = "team"
    api_version = "1.0"

    def inspect(self, context: ScanContext) -> list[Finding]:
        marker = context.options.get("marker", "pyproject.toml")
        exists = context.input(marker).is_file()
        return [
            self.finding(
                "TEAM001",
                "Team manifest found" if exists else "Team manifest is missing",
                status=Status.PASS if exists else Status.WARNING,
            )
        ]


def create() -> DoctorModule:
    return TeamDoctor()
```

Put the plugin's settings in a `[team]` table. Discovery via `devdoctor plugins list` reads package metadata. Use `devdoctor check team --trust-plugin team` to import and execute the factory. In Python pass `Permissions(trusted_plugins=("team",))`. Installed trusted plugins are ordinary Python code and have the access of your interpreter.

Use `DiagnosticRule` and `RuleDoctor("team", (rule,))` to compose custom local rules. A rule implements `evaluate(context)` and returns typed `Finding` objects with the containing module's name. Implement `async run(context)` for async I/O and use `context.remaining()` as the operation budget. Return safe summaries in evidence fields.
