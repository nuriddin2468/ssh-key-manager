// The extension's words in the app's three languages. The language is the
// first of the user's preferred languages the app speaks, else English.
// `{name}` marks a value filled in by `t`.

import type { Problem } from './client';

const en = {
  appName: 'SSH Key Manager',
  checking: 'Checking…',
  openApp: 'Open the app',
  connect: 'Connect',
  tryAgain: 'Try again',

  noHostTitle: 'Browser autofill isn’t set up',
  noHostText: 'Install SSH Key Manager, then turn on Browser autofill in its Settings.',
  downloadApp: 'Download SSH Key Manager',
  notRunningTitle: 'SSH Key Manager isn’t running',
  notRunningText: 'Open the app to fill passwords.',
  noVaultTitle: 'No vault yet',
  noVaultText: 'Create a vault in the app first.',
  unpairedTitle: 'Connect this browser',
  unpairedText: 'Connect once to fill and save passwords.',
  revokedTitle: 'Browser disconnected',
  revokedText: 'It was disconnected in the app, or another vault is open.',
  otherVaultTitle: 'Another vault is open',
  otherVaultText: 'To fill passwords, open the vault this browser is connected to.',
  connectAgain: 'Connect again',
  lockedTitle: 'The vault is locked',
  lockedText: 'Unlock it to fill passwords.',
  unlockInApp: 'Unlock',
  readyTitle: 'Connected',
  readyText: 'Click a login field on a site to fill it.',
  disconnect: 'Disconnect this browser',
  failedTitle: 'Something went wrong',
  failedText: 'Try again in a moment.',

  suggestionsTitle: 'Browser’s own suggestions',
  suggestionsText: 'Turn off so {browser} stops offering to save passwords and fill forms.',
  suggestionsLocked: 'Set by your organization or another extension.',
  suggestionsSaved:
    'Passwords already in {browser} still show. Import them into the app, then delete them in {browser}.',
  suggestionsOpen: 'Open the browser’s passwords',
  suggestionsDenied: 'Not changed: the browser didn’t allow it.',

  connectTitle: 'Connect to SSH Key Manager',
  connectIntro: 'Connect once to fill passwords from your vault.',
  connectCode: 'Connection code',
  connectCompare: 'If the app shows the same code, choose Connect there.',
  connectWaiting: 'Waiting for you to confirm in the app…',
  connectDoneText: 'You can close this tab and fill passwords on any site.',
  connectDenied: 'The connection was declined in the app.',
  connectExpired: 'No answer in time. Try again.',
  connectBusy: 'Another browser is connecting. Finish that, then try again.',
  connectLocked: 'The vault is locked. Unlock it to continue.',
  connectNotRunning: 'SSH Key Manager isn’t running. Open it to continue.',
  updateApp: 'Update SSH Key Manager, then try again.',
  connectFailed: 'Couldn’t connect. Try again.',

  menuLabel: 'Saved logins',
  menuHint: 'SSH Key Manager can fill this field. Press Down Arrow to choose.',
  noUsername: 'No username',
  fillConfirm: 'Confirm in the app.',
  fillDenied: 'Declined in the app.',
  fillExpired: 'No answer in the app. Choose the login again.',
  fillBusy: 'Answer the app’s open question first.',
  fillTooMany: 'Too many tries. Try again in a minute.',

  code: '2FA code',
  codeFor: '2FA code for {title}',
  codesLabel: '2FA codes',
  codeDoesntFit: 'Copy the code from the extension’s popup.',
  showCode: 'Show 2FA code',
  codeChangesIn: 'New code in {seconds} s',
  copy: 'Copy',
  copied: 'Copied',
  copyFailed: 'Couldn’t copy. Type the code in.',

  setupTitle: 'Save 2FA for {site}?',
  setupTo: 'Save to',
  newLogin: 'New login',
  has2fa: '{title}, has 2FA',
  chooseLogin: 'Choose a login',
  setupChoose: 'Choose a login.',
  setupReplaceTitle: 'Replace the saved 2FA?',
  setupReplaceText: '{login}: the old one stays in its history.',
  replace: 'Replace',
  setupGoneTitle: 'Save it anyway?',
  setupGoneText: 'The page no longer shows this setup key.',
  setupChanged: 'The page shows another key now. Check the login and save.',
  setupSaved: '2FA saved',
  setupKept: 'This 2FA is already saved',
  setupNext: 'Enter the code on the site to finish.',
  fillCode: 'Fill code',
  add2fa: 'Add 2FA',
  scanQr: 'Scan QR code',
  setupKey: 'Setup key',
  setupKeyHint: 'The site shows it next to the QR code.',
  qrFound: 'Found: {name}',
  qrNone: 'No 2FA QR code in view. Scroll to it, then try again.',
  badKey: 'This isn’t a 2FA setup key.',

  saveTitle: 'Save login for {site}?',
  updateTitle: 'Update password for {title}?',
  save: 'Save',
  update: 'Update',
  notNow: 'Not now',
  saved: 'Saved',
  savedIn: 'Saved in the {project} project',
  updated: 'Password updated',
  saveFailed: 'Couldn’t save. Try again.',
  saveOutdatedApp: 'Update SSH Key Manager to save logins.',
  codesOutdatedApp: 'Update SSH Key Manager to fill 2FA codes.',
  saveExpired: 'Timed out. Sign in again to save it.',
  openAndSave: 'Open and save',
  alreadySaved: 'Already saved',
  unlockWaiting: 'Waiting for the vault to unlock…',
  usernamePlaceholder: 'Username (optional)',
  siteLogins: 'Logins for {site}',
  siteLoginsNone: 'No logins for this site yet.',
  siteLoginsFailed: 'Couldn’t load logins. Reopen the popup.',
  editLogin: 'Edit {login}',
  edit: 'Edit',
  usernameField: 'Username',
  newPassword: 'New password',
  newPasswordHint: 'Leave empty to keep the current one.',
  showPassword: 'Show password',
  hidePassword: 'Hide password',
  cancel: 'Cancel',
  keepLogin: 'Keep login',
  loginChanged: 'Saved. The old version stays in history.',
  moveToBin: 'Move to recycle bin',
  moveToBinConfirm: 'Move {login} to the recycle bin? You can restore it later.',
  movedToBin: 'Moved to the recycle bin',
  removeReady: 'Vault unlocked. Choose Move to recycle bin.',
  changeLocked: 'Unlock the vault, then try again.',
  changeNotFound: 'This login was removed or changed in the app.',
  changeTooMany: 'Too many changes. Try again in a minute.',
  changeFailed: 'Couldn’t save the change. Try again.',
  outdatedApp: 'Update SSH Key Manager to change logins here.',

  signInFailedTitle: 'Couldn’t sign in?',
  signInFailedText: 'The password saved for {login} may be out of date.',
  signInRemove: 'Remove from vault',
  signInUpdateHint: 'Sign in with the current password to update it.',
  loginTitle: '“{title}”',
  loginTitleUser: '“{title}” ({username})',
  close: 'Close',
};

export type Key = keyof typeof en;
type Strings = Record<Key, string>;

const ru: Strings = {
  appName: 'SSH Key Manager',
  checking: 'Проверка…',
  openApp: 'Открыть приложение',
  connect: 'Подключить',
  tryAgain: 'Повторить',

  noHostTitle: 'Автозаполнение не настроено',
  noHostText: 'Установите SSH Key Manager и включите в его настройках «Автозаполнение в браузере».',
  downloadApp: 'Скачать SSH Key Manager',
  notRunningTitle: 'SSH Key Manager не запущен',
  notRunningText: 'Откройте приложение, чтобы заполнять пароли.',
  noVaultTitle: 'Хранилища пока нет',
  noVaultText: 'Сначала создайте хранилище в приложении.',
  unpairedTitle: 'Подключите этот браузер',
  unpairedText: 'Подключите один раз, чтобы заполнять и сохранять пароли.',
  revokedTitle: 'Браузер отключён',
  revokedText: 'Его отключили в приложении, или открыто другое хранилище.',
  otherVaultTitle: 'Открыто другое хранилище',
  otherVaultText: 'Чтобы заполнять пароли, откройте хранилище, к которому подключён браузер.',
  connectAgain: 'Подключить снова',
  lockedTitle: 'Хранилище заблокировано',
  lockedText: 'Разблокируйте его, чтобы заполнять пароли.',
  unlockInApp: 'Разблокировать',
  readyTitle: 'Подключено',
  readyText: 'Нажмите на поле входа на сайте, чтобы заполнить его.',
  disconnect: 'Отключить этот браузер',
  failedTitle: 'Что-то пошло не так',
  failedText: 'Попробуйте ещё раз чуть позже.',

  suggestionsTitle: 'Подсказки самого браузера',
  suggestionsText: 'Выключите, чтобы {browser} не предлагал сохранять пароли и заполнять формы.',
  suggestionsLocked: 'Задано вашей организацией или другим расширением.',
  suggestionsSaved:
    'Пароли, уже сохранённые в {browser}, по-прежнему подсказываются. Импортируйте их в приложение и удалите в {browser}.',
  suggestionsOpen: 'Открыть пароли браузера',
  suggestionsDenied: 'Не изменено: браузер не дал разрешения.',

  connectTitle: 'Подключение к SSH Key Manager',
  connectIntro: 'Подключите один раз, чтобы заполнять пароли из хранилища.',
  connectCode: 'Код подключения',
  connectCompare: 'Если приложение показывает тот же код, нажмите там «Подключить».',
  connectWaiting: 'Ждём подтверждения в приложении…',
  connectDoneText: 'Вкладку можно закрыть и заполнять пароли на любом сайте.',
  connectDenied: 'Подключение отклонено в приложении.',
  connectExpired: 'Время ответа истекло. Попробуйте ещё раз.',
  connectBusy: 'Подключается другой браузер. Завершите это и попробуйте снова.',
  connectLocked: 'Хранилище заблокировано. Разблокируйте его, чтобы продолжить.',
  connectNotRunning: 'SSH Key Manager не запущен. Откройте его, чтобы продолжить.',
  updateApp: 'Обновите SSH Key Manager и попробуйте снова.',
  connectFailed: 'Не удалось подключиться. Попробуйте ещё раз.',

  menuLabel: 'Сохранённые логины',
  menuHint: 'SSH Key Manager может заполнить это поле. Нажмите стрелку вниз, чтобы выбрать.',
  noUsername: 'Без имени пользователя',
  fillConfirm: 'Подтвердите в приложении.',
  fillDenied: 'Отклонено в приложении.',
  fillExpired: 'Нет ответа в приложении. Выберите логин снова.',
  fillBusy: 'Сначала ответьте на вопрос в приложении.',
  fillTooMany: 'Слишком много попыток. Попробуйте через минуту.',

  code: 'Код 2FA',
  codeFor: 'Код 2FA для {title}',
  codesLabel: 'Коды 2FA',
  codeDoesntFit: 'Скопируйте код в окне расширения.',
  showCode: 'Показать код 2FA',
  codeChangesIn: 'Новый код через {seconds} с',
  copy: 'Копировать',
  copied: 'Скопировано',
  copyFailed: 'Не удалось скопировать. Введите код вручную.',

  setupTitle: 'Сохранить 2FA для {site}?',
  setupTo: 'Куда сохранить',
  newLogin: 'Новый логин',
  has2fa: '{title}, 2FA уже есть',
  chooseLogin: 'Выберите логин',
  setupChoose: 'Выберите логин.',
  setupReplaceTitle: 'Заменить секрет 2FA?',
  setupReplaceText: '{login}: прежний секрет останется в истории.',
  replace: 'Заменить',
  setupGoneTitle: 'Всё равно сохранить?',
  setupGoneText: 'Этого ключа настройки на странице больше нет.',
  setupChanged: 'На странице теперь другой ключ. Проверьте логин и сохраните.',
  setupSaved: 'Секрет 2FA сохранён',
  setupKept: 'Этот секрет 2FA уже сохранён',
  setupNext: 'Введите код на сайте, чтобы завершить.',
  fillCode: 'Вставить код',
  add2fa: 'Добавить 2FA',
  scanQr: 'Сканировать QR-код',
  setupKey: 'Ключ настройки',
  setupKeyHint: 'Сайт показывает его рядом с QR-кодом.',
  qrFound: 'Найдено: {name}',
  qrNone: 'QR-кода для 2FA не видно. Прокрутите к нему и попробуйте снова.',
  badKey: 'Это не ключ настройки 2FA.',

  saveTitle: 'Сохранить логин для {site}?',
  updateTitle: 'Обновить пароль для {title}?',
  save: 'Сохранить',
  update: 'Обновить',
  notNow: 'Не сейчас',
  saved: 'Сохранено',
  savedIn: 'Сохранено в проекте {project}',
  updated: 'Пароль обновлён',
  saveFailed: 'Не удалось сохранить. Попробуйте ещё раз.',
  saveOutdatedApp: 'Обновите SSH Key Manager, чтобы сохранять логины.',
  codesOutdatedApp: 'Обновите SSH Key Manager, чтобы вставлять коды 2FA.',
  saveExpired: 'Время вышло. Войдите снова, чтобы сохранить.',
  openAndSave: 'Открыть и сохранить',
  alreadySaved: 'Уже сохранено',
  unlockWaiting: 'Ждём разблокировки хранилища…',
  usernamePlaceholder: 'Имя пользователя (необязательно)',
  siteLogins: 'Логины для {site}',
  siteLoginsNone: 'Для этого сайта логинов пока нет.',
  siteLoginsFailed: 'Не удалось загрузить логины. Откройте окно расширения снова.',
  editLogin: 'Изменить {login}',
  edit: 'Изменить',
  usernameField: 'Имя пользователя',
  newPassword: 'Новый пароль',
  newPasswordHint: 'Оставьте пустым, чтобы не менять.',
  showPassword: 'Показать пароль',
  hidePassword: 'Скрыть пароль',
  cancel: 'Отмена',
  keepLogin: 'Оставить логин',
  loginChanged: 'Сохранено. Прежняя версия осталась в истории.',
  moveToBin: 'Переместить в корзину',
  moveToBinConfirm: 'Переместить {login} в корзину? Его можно будет восстановить.',
  movedToBin: 'Перемещено в корзину',
  removeReady: 'Хранилище разблокировано. Нажмите «Переместить в корзину».',
  changeLocked: 'Разблокируйте хранилище и попробуйте снова.',
  changeNotFound: 'Этот логин удалили или изменили в приложении.',
  changeTooMany: 'Слишком много изменений. Попробуйте через минуту.',
  changeFailed: 'Не удалось сохранить изменение. Попробуйте ещё раз.',
  outdatedApp: 'Обновите SSH Key Manager, чтобы менять логины здесь.',

  signInFailedTitle: 'Не получилось войти?',
  signInFailedText: 'Возможно, пароль, сохранённый для {login}, устарел.',
  signInRemove: 'Удалить из хранилища',
  signInUpdateHint: 'Войдите с действующим паролем, чтобы обновить его.',
  loginTitle: '«{title}»',
  loginTitleUser: '«{title}» ({username})',
  close: 'Закрыть',
};

const uz: Strings = {
  appName: 'SSH Key Manager',
  checking: 'Tekshirilmoqda…',
  openApp: 'Ilovani ochish',
  connect: 'Ulash',
  tryAgain: 'Qayta urinish',

  noHostTitle: 'Avtomatik toʻldirish sozlanmagan',
  noHostText:
    'SSH Key Managerni oʻrnating va uning Sozlamalarida «Brauzerda avtomatik toʻldirish»ni yoqing.',
  downloadApp: 'SSH Key Managerni yuklab olish',
  notRunningTitle: 'SSH Key Manager ishlamayapti',
  notRunningText: 'Parollarni toʻldirish uchun ilovani oching.',
  noVaultTitle: 'Hali ombor yoʻq',
  noVaultText: 'Avval ilovada ombor yarating.',
  unpairedTitle: 'Bu brauzerni ulang',
  unpairedText: 'Parollarni toʻldirish va saqlash uchun bir marta ulang.',
  revokedTitle: 'Brauzer uzildi',
  revokedText: 'U ilovada uzilgan yoki boshqa ombor ochiq.',
  otherVaultTitle: 'Boshqa ombor ochiq',
  otherVaultText: 'Parollarni toʻldirish uchun brauzer ulangan omborni oching.',
  connectAgain: 'Qayta ulash',
  lockedTitle: 'Ombor qulflangan',
  lockedText: 'Parollarni toʻldirish uchun uni oching.',
  unlockInApp: 'Omborni ochish',
  readyTitle: 'Ulangan',
  readyText: 'Toʻldirish uchun saytdagi kirish maydonini bosing.',
  disconnect: 'Bu brauzerni uzish',
  failedTitle: 'Nimadir notoʻgʻri ketdi',
  failedText: 'Birozdan keyin qayta urinib koʻring.',

  suggestionsTitle: 'Brauzerning oʻz takliflari',
  suggestionsText:
    '{browser} parollarni saqlash va formalarni toʻldirishni taklif qilmasligi uchun oʻchiring.',
  suggestionsLocked: 'Tashkilotingiz yoki boshqa kengaytma tomonidan belgilangan.',
  suggestionsSaved:
    '{browser}dagi parollar avvalgidek koʻrsatiladi. Ularni ilovaga import qiling va {browser}da oʻchiring.',
  suggestionsOpen: 'Brauzer parollarini ochish',
  suggestionsDenied: 'Oʻzgartirilmadi: brauzer ruxsat bermadi.',

  connectTitle: 'SSH Key Managerga ulanish',
  connectIntro: 'Ombordagi parollarni toʻldirish uchun bir marta ulang.',
  connectCode: 'Ulanish kodi',
  connectCompare: 'Agar ilova ham shu kodni koʻrsatsa, u yerda «Ulash»ni tanlang.',
  connectWaiting: 'Ilovada tasdiqlashingiz kutilmoqda…',
  connectDoneText: 'Varaqni yopib, istalgan saytda parollarni toʻldirishingiz mumkin.',
  connectDenied: 'Ulanish ilovada rad etildi.',
  connectExpired: 'Javob vaqti tugadi. Qayta urinib koʻring.',
  connectBusy: 'Boshqa brauzer ulanmoqda. Uni yakunlab, qayta urinib koʻring.',
  connectLocked: 'Ombor qulflangan. Davom etish uchun uni oching.',
  connectNotRunning: 'SSH Key Manager ishlamayapti. Davom etish uchun uni oching.',
  updateApp: 'SSH Key Managerni yangilang va qayta urinib koʻring.',
  connectFailed: 'Ulanib boʻlmadi. Qayta urinib koʻring.',

  menuLabel: 'Saqlangan loginlar',
  menuHint: 'SSH Key Manager bu maydonni toʻldira oladi. Tanlash uchun pastga strelkasini bosing.',
  noUsername: 'Foydalanuvchi nomi yoʻq',
  fillConfirm: 'Ilovada tasdiqlang.',
  fillDenied: 'Ilovada rad etildi.',
  fillExpired: 'Ilovada javob berilmadi. Loginni qayta tanlang.',
  fillBusy: 'Avval ilovadagi savolga javob bering.',
  fillTooMany: 'Urinishlar juda koʻp. Bir daqiqadan soʻng urinib koʻring.',

  code: '2FA kodi',
  codeFor: '{title} uchun 2FA kodi',
  codesLabel: '2FA kodlari',
  codeDoesntFit: 'Kodni kengaytma oynasidan nusxalang.',
  showCode: '2FA kodini koʻrsatish',
  codeChangesIn: 'Yangi kod {seconds} soniyadan keyin',
  copy: 'Nusxalash',
  copied: 'Nusxalandi',
  copyFailed: 'Nusxalab boʻlmadi. Kodni qoʻlda kiriting.',

  setupTitle: '{site} uchun 2FA saqlansinmi?',
  setupTo: 'Qayerga saqlash',
  newLogin: 'Yangi login',
  has2fa: '{title}, 2FA bor',
  chooseLogin: 'Loginni tanlang',
  setupChoose: 'Loginni tanlang.',
  setupReplaceTitle: 'Saqlangan 2FA almashtirilsinmi?',
  setupReplaceText: '{login}: eskisi tarixda qoladi.',
  replace: 'Almashtirish',
  setupGoneTitle: 'Baribir saqlansinmi?',
  setupGoneText: 'Bu sozlash kaliti endi sahifada yoʻq.',
  setupChanged: 'Sahifada endi boshqa kalit bor. Loginni tekshirib, saqlang.',
  setupSaved: '2FA saqlandi',
  setupKept: 'Bu 2FA allaqachon saqlangan',
  setupNext: 'Yakunlash uchun kodni saytga kiriting.',
  fillCode: 'Kodni kiritish',
  add2fa: '2FA qoʻshish',
  scanQr: 'QR kodni skanerlash',
  setupKey: 'Sozlash kaliti',
  setupKeyHint: 'Sayt uni QR kod yonida koʻrsatadi.',
  qrFound: 'Topildi: {name}',
  qrNone: '2FA QR kodi koʻrinmayapti. Sahifani unga aylantirib, qayta urinib koʻring.',
  badKey: 'Bu 2FA sozlash kaliti emas.',

  saveTitle: '{site} uchun login saqlansinmi?',
  updateTitle: '{title} uchun parol yangilansinmi?',
  save: 'Saqlash',
  update: 'Yangilash',
  notNow: 'Hozir emas',
  saved: 'Saqlandi',
  savedIn: '{project} loyihasiga saqlandi',
  updated: 'Parol yangilandi',
  saveFailed: 'Saqlab boʻlmadi. Qayta urinib koʻring.',
  saveOutdatedApp: 'Loginlarni saqlash uchun SSH Key Managerni yangilang.',
  codesOutdatedApp: '2FA kodlarini kiritish uchun SSH Key Managerni yangilang.',
  saveExpired: 'Vaqt tugadi. Saqlash uchun qayta kiring.',
  openAndSave: 'Ochish va saqlash',
  alreadySaved: 'Allaqachon saqlangan',
  unlockWaiting: 'Ombor ochilishi kutilmoqda…',
  usernamePlaceholder: 'Foydalanuvchi nomi (ixtiyoriy)',
  siteLogins: '{site} uchun loginlar',
  siteLoginsNone: 'Bu sayt uchun hali login yoʻq.',
  siteLoginsFailed: 'Loginlarni yuklab boʻlmadi. Kengaytma oynasini qayta oching.',
  editLogin: 'Tahrirlash: {login}',
  edit: 'Tahrirlash',
  usernameField: 'Foydalanuvchi nomi',
  newPassword: 'Yangi parol',
  newPasswordHint: 'Oʻzgartirmaslik uchun boʻsh qoldiring.',
  showPassword: 'Parolni koʻrsatish',
  hidePassword: 'Parolni yashirish',
  cancel: 'Bekor qilish',
  keepLogin: 'Loginni qoldirish',
  loginChanged: 'Saqlandi. Oldingi versiya tarixda qoladi.',
  moveToBin: 'Savatga koʻchirish',
  moveToBinConfirm: '{login} savatga koʻchirilsinmi? Uni keyin tiklash mumkin.',
  movedToBin: 'Savatga koʻchirildi',
  removeReady: 'Ombor ochildi. «Savatga koʻchirish»ni tanlang.',
  changeLocked: 'Omborni oching va qayta urinib koʻring.',
  changeNotFound: 'Bu login ilovada oʻchirilgan yoki oʻzgartirilgan.',
  changeTooMany: 'Oʻzgarishlar juda koʻp. Bir daqiqadan soʻng urinib koʻring.',
  changeFailed: 'Oʻzgarishni saqlab boʻlmadi. Qayta urinib koʻring.',
  outdatedApp: 'Bu yerda loginlarni oʻzgartirish uchun SSH Key Managerni yangilang.',

  signInFailedTitle: 'Kirib boʻlmadimi?',
  signInFailedText: '{login} uchun saqlangan parol eskirgan boʻlishi mumkin.',
  signInRemove: 'Ombordan olib tashlash',
  signInUpdateHint: 'Yangilash uchun amaldagi parol bilan kiring.',
  loginTitle: '«{title}»',
  loginTitleUser: '«{title}» ({username})',
  close: 'Yopish',
};

export const LOCALES = { en, ru, uz } as const;
export type Language = keyof typeof LOCALES;

/** The first of the user's languages that the extension speaks. */
export function pickLanguage(preferred: readonly string[]): Language {
  for (const tag of preferred) {
    const base = tag.toLowerCase().split('-')[0];
    if (base === 'en' || base === 'ru' || base === 'uz') return base;
  }
  return 'en';
}

const language = pickLanguage(
  typeof navigator === 'undefined' ? [] : (navigator.languages ?? [navigator.language]),
);

export function t(key: Key, values: Record<string, string> = {}): string {
  return LOCALES[language][key].replace(/\{(\w+)\}/g, (match, name: string) =>
    name in values ? (values[name] ?? match) : match,
  );
}

export function currentLanguage(): Language {
  return language;
}

/** What to say when a login couldn't be edited or removed. */
export function changeProblem(problem: Problem | undefined): Key {
  switch (problem) {
    case 'locked':
      return 'changeLocked';
    case 'notFound':
      return 'changeNotFound';
    case 'tooMany':
      return 'changeTooMany';
    case 'outdatedApp':
      return 'outdatedApp';
    default:
      return 'changeFailed';
  }
}

/**
 * What the save banner says when the login wasn't saved. A login that waited
 * too long (`expired`) is gone: signing in again brings it back. One that
 * waited for the vault (`locked`) or for the app to start (`notRunning`)
 * until the wait ended says to unlock it: the banner's button opens the app.
 */
export function saveProblem(problem: Problem | undefined): Key {
  switch (problem) {
    case 'locked':
    case 'notRunning':
      return 'changeLocked';
    case 'expired':
      return 'saveExpired';
    case 'outdatedApp':
      return 'saveOutdatedApp';
    default:
      return 'saveFailed';
  }
}

/** What to say when a 2FA secret wasn't saved. */
export function setupProblem(problem: Problem | undefined): Key {
  return problem === 'outdatedApp' ? 'updateApp' : changeProblem(problem);
}

/** What to say when the popup got no 2FA code. */
export function codeProblem(problem: Problem | undefined): Key {
  switch (problem) {
    case 'denied':
      return 'fillDenied';
    case 'expired':
      return 'connectExpired';
    case 'busy':
      return 'fillBusy';
    case 'tooMany':
      return 'fillTooMany';
    case 'locked':
      return 'changeLocked';
    case 'notFound':
      return 'changeNotFound';
    case 'outdatedApp':
      return 'updateApp';
    default:
      return 'failedText';
  }
}

/** A login named as the extension's texts quote it: “Title” (username). */
export function loginName(login: { title: string; username: string }): string {
  return login.username
    ? t('loginTitleUser', { title: login.title, username: login.username })
    : t('loginTitle', { title: login.title });
}
