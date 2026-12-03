"""Проверка версий прошивок: известные уязвимости и минимально допустимые версии

Сверка идёт по платформе и версии ПО, которые определяет опрос (RouterOS, Linux, Cisco IOS)
Список уязвимостей встроенный и небольшой — его можно дополнять: каждая запись содержит
диапазоны уязвимых версий по данным производителя и NVD. Для Linux сверяется версия ядра;
дистрибутивы переносят исправления в старые ветки, поэтому совпадение — повод проверить, а не приговор
"""

import re
from dataclasses import dataclass, field

# диапазон
Range = tuple[str | None, str, bool]


@dataclass(frozen=True)
class Vuln:
    id: str
    platform: str
    cvss: float
    title: str
    fixed: str
    ranges: tuple[Range, ...]
    note: str = ""
    url: str = ""


VULNS: tuple[Vuln, ...] = (
    Vuln(
        "CVE-2018-14847",
        "routeros",
        9.1,
        "Winbox: чтение произвольных файлов без аутентификации (в т.ч. базы пользователей) и запись файлов",
        "6.40.8 (bugfix), 6.42.1",
        ((None, "6.40.8", False), ("6.41", "6.42", True)),
        "Массово эксплуатировалась ботнетами; закройте доступ к Winbox (порт 8291) извне",
        "https://nvd.nist.gov/vuln/detail/CVE-2018-14847",
    ),
    Vuln(
        "CVE-2023-30799",
        "routeros",
        9.1,
        "Повышение привилегий admin → super-admin через Winbox/HTTP с выполнением произвольного кода",
        "6.49.7, 7.7",
        ((None, "6.49.7", False), ("7.0", "7.7", False)),
        "Нужна учётная запись администратора — опасно вместе с паролями по умолчанию",
        "https://mikrotik.com/supportsec/cve-2023-30799",
    ),
    Vuln(
        "CVE-2023-32154",
        "routeros",
        7.5,
        "Выход за границы памяти при разборе IPv6 Router Advertisement — удалённое выполнение кода",
        "6.48.7 (long-term), 6.49.8, 7.9.1",
        ((None, "6.48.7", False), ("6.49", "6.49.8", False), ("7.0", "7.9.1", False)),
        "Опасно, только если включён приём IPv6 RA (accept-router-advertisements)",
        "https://mikrotik.com/supportsec/cve-2023-32154",
    ),
    Vuln(
        "CVE-2024-54772",
        "routeros",
        5.4,
        "Winbox: перебор имён пользователей по различиям в ответах сервера",
        "6.49.18; для 7.x — новее 7.17.2",
        (("6.43", "6.49.18", False), ("7.0", "7.17.2", True)),
        "Упрощает подбор паролей; ограничьте доступ к Winbox доверенными адресами",
        "https://nvd.nist.gov/vuln/detail/CVE-2024-54772",
    ),
    Vuln(
        "CVE-2016-5195",
        "linux",
        7.8,
        "Dirty COW: локальное повышение привилегий до root через copy-on-write",
        "4.4.26, 4.7.9, 4.8.3",
        (("2.6.22", "4.4.26", False), ("4.5", "4.7.9", False), ("4.8", "4.8.3", False)),
        "Сверка по версии ядра; дистрибутивы переносят исправления — проверьте пакет ядра",
        "https://nvd.nist.gov/vuln/detail/CVE-2016-5195",
    ),
    Vuln(
        "CVE-2022-0847",
        "linux",
        7.8,
        "Dirty Pipe: локальное повышение привилегий — запись в файлы, доступные только для чтения",
        "5.10.102, 5.15.25, 5.16.11",
        (
            ("5.8", "5.10.102", False),
            ("5.11", "5.15.25", False),
            ("5.16", "5.16.11", False),
        ),
        "Сверка по версии ядра; дистрибутивы переносят исправления — проверьте пакет ядра",
        "https://nvd.nist.gov/vuln/detail/CVE-2022-0847",
    ),
)

PLATFORM_NAMES = {
    "routeros": "MikroTik RouterOS",
    "linux": "Linux (ядро)",
    "ios": "Cisco IOS",
}


def parse_version(v: str) -> tuple[int, ...]:
    """«7.16.2 (stable)» → (7, 16, 2); «6.1.0-28-amd64» → (6, 1, 0); «15.9(3)M6» → (15, 9, 3)."""
    m = re.match(r"\s*v?(\d+(?:\.\d+)*)(?:\((\d+)\))?", v or "")
    if not m:
        return ()
    parts = [int(x) for x in m.group(1).split(".")]
    if m.group(2):
        parts.append(int(m.group(2)))
    return tuple(parts)


_PRE = re.compile(r"\s*v?\d+(?:\.\d+)*\s*[-.]?(rc|beta|alpha)\d*", re.I)


def version_key(v: str) -> tuple:
    """Ключ сравнения: числа дополнены нулями до одной длины (7.15 = 7.15.0), предрелиз ниже релиза
    (7.7rc1 < 7.7). Пустой кортеж — версию разобрать не удалось."""
    nums = parse_version(v)
    if not nums:
        return ()
    padded = tuple(nums) + (0,) * (6 - len(nums)) if len(nums) < 6 else tuple(nums)
    return padded + (0 if _PRE.match(v or "") else 1,)


def _in_range(ver: tuple, r: Range) -> bool:
    lo, hi, incl = r
    if lo is not None and ver < version_key(lo):
        return False
    h = version_key(hi)
    return ver <= h if incl else ver < h


def severity(cvss: float) -> str:
    return "critical" if cvss >= 9 else "warning" if cvss >= 4 else "info"


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    fixed: str = ""
    note: str = ""
    url: str = ""
    cvss: float | None = None
    extra: dict = field(default_factory=dict)


def check(
    platform: str, os_version: str, min_versions: dict[str, str] | None = None
) -> list[Finding]:
    """Уязвимости и нарушения политики минимальных версий для одного устройства."""
    ver = version_key(os_version)
    if not platform or not ver:
        return []
    out: list[Finding] = []
    for v in VULNS:
        if v.platform == platform and any(_in_range(ver, r) for r in v.ranges):
            out.append(
                Finding(v.id, severity(v.cvss), v.title, v.fixed, v.note, v.url, v.cvss)
            )
    need = (min_versions or {}).get(platform, "").strip()
    if need and version_key(need) and ver < version_key(need):
        out.append(
            Finding(
                "policy",
                "warning",
                f"Версия {os_version} ниже минимально допустимой {need}",
                need,
                "Минимальная версия задана в Настройках → Обнаружение",
            )
        )
    out.sort(key=lambda f: -(f.cvss or 0))
    return out
