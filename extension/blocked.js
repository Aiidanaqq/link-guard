// Страница блокировки: показывает вердикт, причины и кнопки действий.

import { getLang, t, translatePage } from './i18n.js';

// Адрес может прийти двумя путями:
// - от background.js (проверка на сервере): ?url=...&result={...}
// - от правила declarativeNetRequest (локальная база): ?source=blocklist&url=<адрес как есть>
function readParams() {
  const query = location.search.slice(1);
  if (query.startsWith('source=blocklist&url=')) {
    const url = query.slice('source=blocklist&url='.length);
    return { url, result: { verdict: 'fraud', reasons: [{ code: 'blocklist' }] } };
  }
  const params = new URLSearchParams(query);
  let result = { verdict: 'fraud', reasons: [] };
  try {
    result = JSON.parse(params.get('result')) ?? result;
  } catch {
    // повреждённые параметры: показываем общее предупреждение
  }
  return { url: params.get('url') ?? '', result };
}

function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

async function render() {
  const lang = await getLang();
  const { url, result } = readParams();
  const isFraud = result.verdict !== 'suspicious';

  document.getElementById('card').dataset.verdict = isFraud ? 'fraud' : 'suspicious';
  document.getElementById('title').dataset.i18n = isFraud ? 'fraudTitle' : 'suspiciousTitle';
  document.getElementById('lead').dataset.i18n = isFraud ? 'fraudLead' : 'suspiciousLead';
  translatePage(lang);

  document.getElementById('domain').textContent = hostOf(url);

  // Причины выводятся через textContent, без innerHTML: защита от XSS через адрес.
  const list = document.getElementById('reasons');
  for (const reason of result.reasons ?? []) {
    const item = document.createElement('li');
    item.textContent = t(lang, `reason_${reason.code}`, { brand: reason.brand });
    list.append(item);
  }

  const proceed = document.getElementById('proceed');
  proceed.hidden = isFraud; // на мошеннический сайт пройти нельзя, на подозрительный - можно
  proceed.addEventListener('click', async () => {
    await chrome.runtime.sendMessage({ type: 'bypass', host: new URL(url).hostname.replace(/^www\./, '') });
    location.href = url;
  });

  document.getElementById('close').addEventListener('click', async () => {
    const tab = await chrome.tabs.getCurrent();
    chrome.tabs.remove(tab.id);
  });

  const status = document.getElementById('status');
  document.getElementById('report').addEventListener('click', async (event) => {
    event.target.disabled = true;
    const ok = await chrome.runtime.sendMessage({ type: 'report', url, reportType: 'false_positive' });
    status.textContent = t(lang, ok ? 'reportSent' : 'reportFailed');
  });

  if (isFraud) {
    const { blockedCount = 0 } = await chrome.storage.local.get('blockedCount');
    await chrome.storage.local.set({ blockedCount: blockedCount + 1 });
  }

  document.getElementById('close').focus();
}

render();
