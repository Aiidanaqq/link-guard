// Тексты интерфейса на русском и кыргызском. Язык выбирается во всплывающем окне.
// Кыргызские переводы нужно проверить у носителя языка.

const TEXTS = {
  ru: {
    fraudTitle: 'Мошеннический сайт заблокирован',
    suspiciousTitle: 'Подозрительная ссылка',
    fraudLead: 'Этот сайт, скорее всего, создан, чтобы украсть ваши деньги или данные карты. Не вводите на нём пароли и коды из SMS.',
    suspiciousLead: 'Сайт имеет признаки мошенничества. Откройте его, только если уверены, что ссылку прислал знакомый человек.',
    reasonsTitle: 'Почему:',
    close: 'Закрыть страницу',
    proceed: 'Всё равно открыть',
    reportMistake: 'Это ошибка',
    reportSent: 'Спасибо! Сообщение отправлено.',
    reportFailed: 'Не удалось отправить. Попробуйте позже.',
    popupOn: 'Защита включена',
    popupServerOk: 'Сервер проверки доступен',
    popupServerDown: 'Сервер недоступен: работает только локальная база',
    popupBlocked: 'Заблокировано сайтов',
    popupLanguage: 'Язык',
    reason_blocklist: 'Сайт есть в базе мошеннических доменов',
    reason_safe_browsing: 'Google Safe Browsing отметил сайт как опасный',
    reason_lookalike: 'Адрес похож на официальный сайт {brand}, но это не он',
    reason_brand_in_url: 'В адресе есть название {brand}, но сайт не официальный',
    reason_ip_host: 'Вместо имени сайта используется IP-адрес',
    reason_punycode: 'В адресе есть похожие буквы другого алфавита',
    reason_keywords: 'В адресе есть слова-приманки (кредит, бонус, выплата и т. п.)',
    reason_insecure_login: 'Страница входа без защищённого соединения (нет HTTPS)',
    reason_shortener: 'Сокращённая ссылка скрывает настоящий адрес',
    reason_invalid_url: 'Некорректный адрес',
  },
  ky: {
    fraudTitle: 'Алдамчы сайт бөгөттөлдү',
    suspiciousTitle: 'Шектүү шилтеме',
    fraudLead: 'Бул сайт акчаңызды же картаңыздын маалыматын уурдоо үчүн түзүлгөн болушу мүмкүн. Ага сырсөздү жана SMS коддорун киргизбеңиз.',
    suspiciousLead: 'Сайтта алдамчылыктын белгилери бар. Шилтемени тааныш адам жибергенине ишенсеңиз гана ачыңыз.',
    reasonsTitle: 'Себеби:',
    close: 'Баракты жабуу',
    proceed: 'Баары бир ачуу',
    reportMistake: 'Бул ката',
    reportSent: 'Рахмат! Билдирүү жөнөтүлдү.',
    reportFailed: 'Жөнөтүлгөн жок. Кийинчерээк аракет кылыңыз.',
    popupOn: 'Коргоо күйгүзүлгөн',
    popupServerOk: 'Текшерүү сервери иштеп жатат',
    popupServerDown: 'Сервер жеткиликсиз: жергиликтүү база гана иштейт',
    popupBlocked: 'Бөгөттөлгөн сайттар',
    popupLanguage: 'Тил',
    reason_blocklist: 'Сайт алдамчы домендердин базасында бар',
    reason_safe_browsing: 'Google Safe Browsing бул сайтты коркунучтуу деп белгилеген',
    reason_lookalike: 'Дарек {brand} расмий сайтына окшош, бирок ал эмес',
    reason_brand_in_url: 'Даректе {brand} аталышы бар, бирок сайт расмий эмес',
    reason_ip_host: 'Сайттын аталышынын ордуна IP-дарек колдонулат',
    reason_punycode: 'Даректе башка алфавиттин окшош тамгалары бар',
    reason_keywords: 'Даректе алдоочу сөздөр бар (кредит, бонус, төлөм ж. б.)',
    reason_insecure_login: 'Кирүү барагы корголбогон (HTTPS жок)',
    reason_shortener: 'Кыскартылган шилтеме чыныгы даректи жашырат',
    reason_invalid_url: 'Дарек туура эмес',
  },
};

const BRAND_NAMES = {
  mbank: 'MBANK', optimabank: 'Optima Bank', bakai: 'Бакай Банк',
  demirbank: 'DemirBank', kicb: 'KICB', nbkr: 'НБКР',
};

export async function getLang() {
  const { lang = 'ru' } = await chrome.storage.local.get('lang');
  return lang in TEXTS ? lang : 'ru';
}

export async function setLang(lang) {
  await chrome.storage.local.set({ lang });
}

export function t(lang, key, params = {}) {
  let text = TEXTS[lang][key] ?? TEXTS.ru[key] ?? key;
  if (params.brand) text = text.replace('{brand}', BRAND_NAMES[params.brand] ?? params.brand);
  return text;
}

// Подставляет переводы во все элементы с атрибутом data-i18n.
export function translatePage(lang) {
  document.documentElement.lang = lang;
  for (const element of document.querySelectorAll('[data-i18n]')) {
    element.textContent = t(lang, element.dataset.i18n);
  }
}
