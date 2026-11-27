// Адрес сервера проверки. Для разработки - локальный сервер, после деплоя - домен с HTTPS.
export const SERVER_URL = 'http://127.0.0.1:8000';

// Сколько хранить результат проверки в кэше расширения (мс).
export const CACHE_TTL_MS = 60 * 60 * 1000;

// Сайты, которые не отправляются на сервер (приватность и скорость).
// Должен совпадать с белым списком сервера (server/app/brands.py).
export const ALLOWLIST = [
  'google.com', 'youtube.com', 'telegram.org', 't.me', 'whatsapp.com',
  'instagram.com', 'wikipedia.org', 'github.com',
  'mbank.kg', 'optimabank.kg', 'bakai.kg', 'demirbank.kg', 'kicb.net', 'nbkr.kg',
];
