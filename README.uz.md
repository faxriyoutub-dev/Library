# DevDoctor

DevDoctor 0.1.0 — backend loyihalari uchun Python kutubxonasi, CLI va kengaytiriladigan diagnostika freymvorki. Muhit sozlamalari, ma'lumotlar bazasi, xavfsizlik, bog'liqliklar, loglar, API, zaxiralar, SQL va fayllarni tekshiradi. CI Windows, Linux va macOS uchun Python 3.10–3.15 matritsasini o'z ichiga oladi.

## O'rnatish va ishga tushirish

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
devdoctor init
devdoctor scan --path .
devdoctor check env
devdoctor report --format markdown
```

Linux va macOS'da virtual muhit uchun `python3 -m venv .venv` va `source .venv/bin/activate` buyruqlaridan foydalaning.

```python
from devdoctor import DevDoctor

doctor = DevDoctor(path=".")
print(doctor.scan().summary())
```

Standart skan lokal va faqat o'qish rejimida ishlaydi. Tarmoq tekshiruviga `--allow-network` bilan, tashqi vositalarga `--allow-tools` bilan ruxsat bering. `devdoctor fix --dry-run` taklifni ko'rsatadi. `--apply` ishlatilganda, diff ko'rsatilgach tasdiq so'raladi. Zaxirani tiklash va saqlash siyosati bo'yicha o'chirish ham tasdiq talab qiladi.

PyPI'da `devdoctor` nomi boshqa paketga tegishli. Distribyutsiya nomi `devdoctor-toolkit`. Terminal buyrug'i va Python importi `devdoctor`.

[CLI](docs/cli.md) · [Sozlamalar](docs/configuration.md) · [Python API](docs/python-api.md) · [Integratsiyalar](docs/integrations.md) · [Xavfsizlik](SECURITY.md)

## PyPI'ga yuklash

PowerShell'da loyiha papkasidan ishga tushiring.

```powershell
.\.venv\Scripts\python.exe scripts\verify_dist.py --check-upload
.\.venv\Scripts\python.exe scripts\verify_dist.py --upload pypi
```

Birinchi buyruq wheel va source distribution'ni tekshiradi. Ikkinchi buyruq PyPI'ga yuklaydi. Twine so'raganda [PyPI hisob sozlamalarida](https://pypi.org/manage/account/#api-tokens) yaratgan API tokeningizni terminalning yashirin maydoniga kiriting. Birinchi nashr uchun token scope'i **Entire account** bo'ladi. Test nashri uchun `--upload testpypi` va alohida TestPyPI tokenidan foydalaning. [Nashr bo'yicha to'liq qo'llanma](docs/releasing.md)
