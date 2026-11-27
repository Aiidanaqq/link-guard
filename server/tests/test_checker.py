"""Модульные тесты движка проверки ссылок. Запуск: cd server && pytest"""

import pytest

from app.checker import check_url, extract_host, levenshtein

BLOCKLIST = {"mbank-bonus.test", "demo-scam.test"}


def codes(result):
    return {r.code for r in result.reasons}


# --- Нормализация адреса -----------------------------------------------------

@pytest.mark.parametrize("url, host", [
    ("https://www.MBank.kg/login", "mbank.kg"),
    ("mbank.kg/path", "mbank.kg"),
    ("http://example.com.:8080/", "example.com"),
])
def test_extract_host(url, host):
    assert extract_host(url) == host


def test_levenshtein():
    assert levenshtein("mbank", "mbank") == 0
    assert levenshtein("mbamk", "mbank") == 1
    assert levenshtein("optimabank", "optlmabamk") == 2


# --- Безопасные сайты (проверка на ложные срабатывания) ----------------------

@pytest.mark.parametrize("url", [
    "https://mbank.kg/",
    "https://online.optimabank.kg/login",
    "https://web.telegram.org/k/",
    "https://www.google.com/search?q=kredit",
    "https://kaktus.media/doc/1",
    "https://kick.com/",          # похоже на 'kicb', но это другое слово
])
def test_safe_sites(url):
    assert check_url(url, BLOCKLIST).verdict == "safe"


# --- Мошеннические и подозрительные ссылки -----------------------------------

def test_blocklist_domain_and_subdomain():
    assert check_url("https://mbank-bonus.test/", BLOCKLIST).verdict == "fraud"
    assert check_url("https://pay.demo-scam.test/x", BLOCKLIST).verdict == "fraud"


@pytest.mark.parametrize("url, brand", [
    ("https://mbamk-kg.com/", "mbank"),          # замена буквы
    ("https://0ptimabank.site/", "optimabank"),  # цифра 0 вместо буквы o
    ("https://optirnabank.com/", "optimabank"),  # rn вместо m
])
def test_lookalike(url, brand):
    result = check_url(url, BLOCKLIST)
    assert ("lookalike", brand) in {(r.code, r.brand) for r in result.reasons}


def test_lookalike_with_bait_word_is_fraud():
    result = check_url("https://mbamk-bonus.com/login", BLOCKLIST)
    assert result.verdict == "fraud"


def test_brand_on_foreign_domain_with_bait_word_is_fraud():
    result = check_url("https://nbkr.kredit-help.xyz/", BLOCKLIST)
    assert "brand_in_url" in codes(result)
    assert result.verdict == "fraud"


def test_ip_host_with_insecure_login_is_suspicious():
    result = check_url("http://203.0.113.5/login", BLOCKLIST)
    assert {"ip_host", "insecure_login"} <= codes(result)
    assert result.verdict == "suspicious"


def test_punycode():
    assert "punycode" in codes(check_url("https://xn--mbnk-0qa.com/", BLOCKLIST))


def test_shortener_alone_is_not_blocked():
    result = check_url("https://bit.ly/abc", BLOCKLIST)
    assert "shortener" in codes(result)
    assert result.verdict == "safe"


def test_score_is_capped_at_100():
    result = check_url("http://mbamk-bonus.test/login", BLOCKLIST | {"mbamk-bonus.test"})
    assert result.score == 100
