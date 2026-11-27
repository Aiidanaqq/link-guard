import { SERVER_URL } from './config.js';
import { getLang, setLang, t, translatePage } from './i18n.js';

async function render() {
  const lang = await getLang();
  translatePage(lang);

  const select = document.getElementById('lang');
  select.value = lang;
  select.addEventListener('change', async () => {
    await setLang(select.value);
    render();
  });

  const { blockedCount = 0 } = await chrome.storage.local.get('blockedCount');
  document.getElementById('count').textContent = blockedCount;

  const server = document.getElementById('server');
  try {
    const response = await fetch(`${SERVER_URL}/health`, { signal: AbortSignal.timeout(2000) });
    server.textContent = t(lang, response.ok ? 'popupServerOk' : 'popupServerDown');
  } catch {
    server.textContent = t(lang, 'popupServerDown');
  }
}

render();
