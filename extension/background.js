// Фоновый service worker расширения: перехватывает переходы и решает, пускать ли на сайт.
//
// Два уровня защиты:
// 1. Домены из базы мошеннических сайтов блокируются правилами declarativeNetRequest
//    ещё до отправки запроса (браузер сам перенаправляет на страницу блокировки).
// 2. Остальные адреса проверяются на сервере при начале перехода (webNavigation).
//    Если сервер недоступен, работает только первый уровень.

import { SERVER_URL, CACHE_TTL_MS, ALLOWLIST } from './config.js';

const BLOCKED_PAGE = chrome.runtime.getURL('blocked.html');

// ---------- Вспомогательные функции ----------

export function hostOf(url) {
  try {
    let host = new URL(url).hostname.toLowerCase().replace(/\.$/, '');
    if (host.startsWith('www.')) host = host.slice(4);
    return host;
  } catch {
    return '';
  }
}

export function matchesDomain(host, domains) {
  return domains.some((d) => host === d || host.endsWith('.' + d));
}

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// ---------- Уровень 1: локальная база и правила declarativeNetRequest ----------

async function syncBlocklist() {
  try {
    const response = await fetch(`${SERVER_URL}/api/blocklist`);
    if (!response.ok) return;
    const { domains } = await response.json();
    await chrome.storage.local.set({ blocklist: domains });
    await applyBlockRules(domains);
  } catch {
    // Сервер недоступен: остаётся прошлый сохранённый список и прошлые правила.
    console.warn('LinkGuard: не удалось обновить базу доменов');
  }
}

async function applyBlockRules(domains) {
  const oldRules = await chrome.declarativeNetRequest.getDynamicRules();
  const newRules = domains.map((domain, index) => ({
    id: index + 1,
    priority: 1,
    action: {
      type: 'redirect',
      // \1 - исходный адрес целиком, чтобы показать его на странице блокировки.
      redirect: { regexSubstitution: `${BLOCKED_PAGE}?source=blocklist&url=\\1` },
    },
    condition: {
      regexFilter: `^(https?://([^/]*\\.)?${escapeRegex(domain)}([:/?#].*)?)$`,
      resourceTypes: ['main_frame'],
    },
  }));
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: oldRules.map((rule) => rule.id),
    addRules: newRules,
  });
}

chrome.runtime.onInstalled.addListener(() => {
  syncBlocklist();
  chrome.alarms.create('sync-blocklist', { periodInMinutes: 60 });
});
chrome.runtime.onStartup.addListener(syncBlocklist);
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'sync-blocklist') syncBlocklist();
});

// ---------- Уровень 2: проверка на сервере ----------

async function checkOnServer(url) {
  const response = await fetch(`${SERVER_URL}/api/check`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
    signal: AbortSignal.timeout(3000),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

async function getVerdict(url) {
  // Кэш в chrome.storage.session очищается при закрытии браузера.
  const key = `check:${url}`;
  const { [key]: cached } = await chrome.storage.session.get(key);
  if (cached && Date.now() - cached.time < CACHE_TTL_MS) return cached.result;

  try {
    const result = await checkOnServer(url);
    await chrome.storage.session.set({ [key]: { time: Date.now(), result } });
    return result;
  } catch {
    return null; // сервер недоступен - не мешаем пользователю
  }
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || !/^https?:/.test(details.url)) return;

  const host = hostOf(details.url);
  if (!host || matchesDomain(host, ALLOWLIST)) return;

  // Пользователь уже выбрал "Всё равно открыть" для этого сайта в текущей сессии.
  const { bypass = [] } = await chrome.storage.session.get('bypass');
  if (bypass.includes(host)) return;

  const result = await getVerdict(details.url);
  if (!result || result.verdict === 'safe') return;

  const params = new URLSearchParams({ url: details.url, result: JSON.stringify(result) });
  await chrome.tabs.update(details.tabId, { url: `${BLOCKED_PAGE}?${params}` });
});

// ---------- Сообщения от страницы блокировки ----------

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.type === 'bypass') {
    chrome.storage.session.get('bypass').then(({ bypass = [] }) =>
      chrome.storage.session.set({ bypass: [...bypass, message.host] }).then(() => sendResponse(true)),
    );
    return true; // ответ будет отправлен асинхронно
  }

  if (message.type === 'report') {
    fetch(`${SERVER_URL}/api/reports`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: message.url, type: message.reportType }),
    })
      .then((response) => sendResponse(response.ok))
      .catch(() => sendResponse(false));
    return true;
  }

  return false;
});
