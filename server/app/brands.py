"""Справочные данные для проверки ссылок.

ВАЖНО: перед использованием сверьте официальные домены с сайтами организаций.
Список намеренно короткий: это прототип, полный справочник будет храниться в БД
(таблица brands) и редактироваться через панель администратора.
"""

# Официальные домены организаций Кыргызстана, которые чаще всего подделывают.
# Ключ - "метка" бренда, по которой ищем похожие домены; значение - официальный домен.
BRANDS: dict[str, str] = {
    "mbank": "mbank.kg",
    "optimabank": "optimabank.kg",
    "bakai": "bakai.kg",
    "demirbank": "demirbank.kg",
    "kicb": "kicb.net",
    "nbkr": "nbkr.kg",
}

# Популярные сайты, которые не отправляются на проверку (белый список).
# Официальные домены брендов тоже считаются безопасными.
ALLOWLIST: set[str] = {
    "google.com",
    "youtube.com",
    "telegram.org",
    "t.me",
    "whatsapp.com",
    "instagram.com",
    "wikipedia.org",
    "github.com",
    *BRANDS.values(),
}

# Сервисы сокращения ссылок: скрывают настоящий адрес.
SHORTENERS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "clck.ru",
    "cutt.ly",
    "is.gd",
    "goo.su",
}

# Слова-приманки в адресе (русский и кыргызский транслитом).
BAIT_WORDS: tuple[str, ...] = (
    "kredit",
    "credit",
    "vyplata",
    "viplata",
    "bonus",
    "priz",
    "podarok",
    "kompensac",
    "tolom",      # кырг. "төлөм" - платёж
    "jardam",     # кырг. "жардам" - помощь
    "sotsial",
    "verify",
    "unblock",
)

# Слова, которые обычно есть в адресе страницы входа.
LOGIN_WORDS: tuple[str, ...] = ("login", "signin", "auth", "verify", "account", "vhod")
