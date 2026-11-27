"""Движок проверки ссылок: нормализация адреса, белый и чёрный списки, эвристики.

Модуль не зависит от FastAPI и сети, поэтому его легко тестировать (tests/test_checker.py).
Внешние проверки (Google Safe Browsing) подключаются в main.py.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .brands import ALLOWLIST, BAIT_WORDS, BRANDS, LOGIN_WORDS, SHORTENERS

# Пороги вердикта (баллы риска от 0 до 100).
FRAUD_THRESHOLD = 70
SUSPICIOUS_THRESHOLD = 40

# Баллы за каждый признак. Начальные значения; уточняются на тестовом наборе.
SCORES = {
    "blocklist": 100,
    "safe_browsing": 100,
    "lookalike": 50,
    "brand_in_url": 45,
    "ip_host": 30,
    "punycode": 30,
    "keywords": 25,
    "insecure_login": 15,
    "shortener": 10,
}

# Символы, которые мошенники подставляют вместо похожих букв (цифры и кириллица).
HOMOGLYPHS = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h",
    "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x",
})


@dataclass
class Reason:
    """Причина повышения риска. Код переводится в расширении на RU/KY."""

    code: str
    brand: str | None = None


@dataclass
class CheckResult:
    verdict: str            # "safe" | "suspicious" | "fraud"
    score: int
    domain: str
    reasons: list[Reason] = field(default_factory=list)


def load_blocklist(path: Path) -> set[str]:
    """Читает список мошеннических доменов: один домен в строке, # - комментарий."""
    if not path.exists():
        return set()
    domains = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            domains.add(line)
    return domains


def extract_host(url: str) -> str:
    """Возвращает домен из адреса в нижнем регистре, без 'www.' и точки в конце.

    Адрес без схемы (например, 'mbank.kg/login') тоже обрабатывается.
    """
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    host = (urlsplit(url).hostname or "").rstrip(".").lower()
    if host.startswith("www."):
        host = host[4:]
    return host


def matches_domain(host: str, domains: set[str]) -> bool:
    """True, если host совпадает с доменом из списка или является его поддоменом."""
    return any(host == d or host.endswith("." + d) for d in domains)


def levenshtein(a: str, b: str) -> int:
    """Расстояние Левенштейна: минимальное число вставок, удалений и замен символов."""
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        for j, cb in enumerate(b, start=1):
            current.append(min(
                previous[j] + 1,               # удаление
                current[j - 1] + 1,            # вставка
                previous[j - 1] + (ca != cb),  # замена
            ))
        previous = current
    return previous[-1]


def _host_labels(host: str) -> list[str]:
    """Части домена без зоны: 'mbank-bonus.kg' -> ['mbank', 'bonus']."""
    parts = host.split(".")[:-1] or [host]
    labels: list[str] = []
    for part in parts:
        labels.extend(p for p in part.split("-") if p)
    return labels


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _has_mixed_or_punycode(host: str) -> bool:
    if "xn--" in host:
        return True
    has_latin = any("a" <= ch <= "z" for ch in host)
    has_non_ascii = any(ord(ch) > 127 for ch in host)
    return has_latin and has_non_ascii


def check_url(url: str, blocklist: set[str]) -> CheckResult:
    """Проверяет ссылку по белому и чёрному спискам и эвристикам, возвращает вердикт."""
    host = extract_host(url)
    path = urlsplit(url if "://" in url else "http://" + url).path.lower()
    scheme = urlsplit(url).scheme.lower() if "://" in url else "http"

    if not host:
        return CheckResult("suspicious", SUSPICIOUS_THRESHOLD, host, [Reason("invalid_url")])

    if matches_domain(host, ALLOWLIST):
        return CheckResult("safe", 0, host)

    reasons: list[Reason] = []

    if matches_domain(host, blocklist):
        reasons.append(Reason("blocklist"))

    if _is_ip(host):
        reasons.append(Reason("ip_host"))
    elif _has_mixed_or_punycode(host):
        reasons.append(Reason("punycode"))

    # Похожие на бренд домены: 'mbamk', 'optirnabank', '0ptimabank'.
    labels = _host_labels(host)
    lookalike_brands: set[str] = set()
    for brand in BRANDS:
        for label in labels:
            if label == brand:
                continue
            normalized = label.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
            # Для коротких названий допускаем только подмену символов, иначе
            # обычные слова ('kick' для 'kicb') давали бы ложные срабатывания.
            max_distance = 0 if len(brand) <= 4 else (1 if len(brand) <= 7 else 2)
            if normalized == brand or levenshtein(normalized, brand) <= max_distance:
                lookalike_brands.add(brand)
                reasons.append(Reason("lookalike", brand))
                break

    # Название бренда внутри чужого домена или пути: 'nbkr.kredit-help.xyz', 'site.com/mbank'.
    for brand in BRANDS:
        if brand in lookalike_brands:
            continue
        if brand in labels or brand in path:
            reasons.append(Reason("brand_in_url", brand))

    words = host + path
    if any(word in words for word in BAIT_WORDS):
        reasons.append(Reason("keywords"))

    if scheme == "http" and any(word in path for word in LOGIN_WORDS):
        reasons.append(Reason("insecure_login"))

    if matches_domain(host, SHORTENERS):
        reasons.append(Reason("shortener"))

    return make_result(host, reasons)


def make_result(host: str, reasons: list[Reason]) -> CheckResult:
    """Складывает баллы причин (максимум 100) и выбирает вердикт по порогам."""
    score = min(100, sum(SCORES.get(r.code, 0) for r in reasons))
    if score >= FRAUD_THRESHOLD:
        verdict = "fraud"
    elif score >= SUSPICIOUS_THRESHOLD:
        verdict = "suspicious"
    else:
        verdict = "safe"
    return CheckResult(verdict, score, host, reasons)
