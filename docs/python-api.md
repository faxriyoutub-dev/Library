# Python API

```python
from devdoctor import DevDoctor, FileDoctor, Permissions, QueryDoctor

results = DevDoctor(path=".").scan("all")
print(results.summary())
print(results.to_dict())
print(FileDoctor(path=".").check().findings)
print(QueryDoctor().analyze_sql("SELECT * FROM orders", dialect="postgres"))
```

`DevDoctor(path=".", config=None, permissions=None, modules=None)` loads project configuration and the standard module registry. Pass `modules` to provide an explicit registry. `scan(module="all")` and `scan_async(module="all")` return `ScanResult`. From a running event loop, await `scan_async` or a module's `check_async()`.

All nine module classes are exported from `devdoctor`. Their constructors accept the project path and optional `ScanConfig` and `Permissions`. Call `check()` or `await check_async()` for the module-level scan. `ScanResult.findings` contains immutable `Finding` objects. `Finding.id` correlates rule, module, title and source location across reruns. It can change if these fields change. JSON uses `schema_version` for consumers.

```python
from devdoctor import APIDoctor, BackupDoctor, Permissions


async def verify_api():
    result = await APIDoctor(permissions=Permissions(network=True)).check_async()
    return result.summary()


backup = BackupDoctor(path=".")
record = backup.create("sqlite", source="data.sqlite")
backup.verify(record.id)
# After reviewing the record and selecting a new destination:
backup.restore(record.id, "recovered.sqlite", confirm=True)
```

Pass `network=True` only for reviewed project targets. To send a configured bearer credential, also add the exact HTTPS origin to `credential_origins`. `local_tools=True` permits optional scanners and native backup clients.

Use `APIDoctor(...).monitor(interval=30, samples=5)` in an async for loop to collect successive fresh health snapshots. Omit samples for continuous monitoring until the caller stops iteration.
