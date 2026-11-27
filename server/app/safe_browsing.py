"""Проверка ссылки через Google Safe Browsing Lookup API (v4).

Ключ берётся из переменной окружения GSB_API_KEY. Если ключа нет или сервис
недоступен, функция возвращает False: проверка продолжается по своей базе и эвристикам.
"""

from __future__ import annotations

import logging
import os

import httpx

log = logging.getLogger(__name__)

API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
TIMEOUT_SECONDS = 2.0


async def is_dangerous(url: str) -> bool:
    api_key = os.getenv("GSB_API_KEY")
    if not api_key:
        return False

    body = {
        "client": {"clientId": "link-guard-diploma", "clientVersion": "0.1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS) as client:
            response = await client.post(API_URL, params={"key": api_key}, json=body)
            response.raise_for_status()
            # Пустой ответ {} означает, что угроз не найдено.
            return bool(response.json().get("matches"))
    except httpx.HTTPError as error:
        # Сбой внешнего сервиса не должен ломать проверку: логируем без адреса пользователя.
        log.warning("Safe Browsing недоступен: %s", type(error).__name__)
        return False
