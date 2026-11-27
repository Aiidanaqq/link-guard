"""LinkGuard API: проверка ссылок для браузерного расширения и Telegram-бота.

Запуск для разработки:  uvicorn app.main:app --reload
Документация API:       http://127.0.0.1:8000/docs
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import asdict
from pathlib import Path
from typing import Literal

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from . import safe_browsing
from .brands import ALLOWLIST
from .checker import Reason, check_url, load_blocklist, make_result, matches_domain

BLOCKLIST_PATH = Path(__file__).with_name("blocklist.txt")
CACHE_TTL_SECONDS = 60 * 60

app = FastAPI(title="LinkGuard API", version="0.1.0")

# Расширение обращается к API со своего адреса chrome-extension://<id>.
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"chrome-extension://[a-p]{32}",
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

blocklist: set[str] = load_blocklist(BLOCKLIST_PATH)

# Кэш результатов в памяти. Ключ - хеш адреса, сам адрес не сохраняется (приватность).
# В рабочей версии кэш переносится в Redis.
_cache: dict[str, tuple[float, dict]] = {}

# Жалобы в прототипе хранятся в памяти; в рабочей версии - таблица reports в PostgreSQL.
_reports: list[dict] = []


class CheckRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class ReasonOut(BaseModel):
    code: str
    brand: str | None = None


class CheckResponse(BaseModel):
    verdict: Literal["safe", "suspicious", "fraud"]
    score: int
    domain: str
    reasons: list[ReasonOut]


class ReportRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    type: Literal["scam", "false_positive"]
    comment: str | None = Field(default=None, max_length=500)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/api/check", response_model=CheckResponse)
async def check(request: CheckRequest) -> dict:
    key = hashlib.sha256(request.url.encode()).hexdigest()
    cached = _cache.get(key)
    if cached and time.monotonic() - cached[0] < CACHE_TTL_SECONDS:
        return cached[1]

    result = check_url(request.url, blocklist)

    # Внешняя проверка нужна только для неизвестных сайтов: сайты из белого списка
    # и уже признанные мошенническими имеют окончательный вердикт.
    is_known = matches_domain(result.domain, ALLOWLIST) or result.verdict == "fraud"
    if result.domain and not is_known and await safe_browsing.is_dangerous(request.url):
        result = make_result(result.domain, [*result.reasons, Reason("safe_browsing")])

    response = asdict(result)
    _cache[key] = (time.monotonic(), response)
    return response


@app.get("/api/blocklist")
def get_blocklist() -> dict:
    """Список мошеннических доменов для локальной блокировки в расширении."""
    return {"domains": sorted(blocklist)}


@app.post("/api/reports", status_code=201)
def create_report(report: ReportRequest) -> dict:
    report_id = len(_reports) + 1
    _reports.append({"id": report_id, **report.model_dump(), "status": "new"})
    return {"id": report_id}
