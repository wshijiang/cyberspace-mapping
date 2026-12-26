;(function () {
  var THEME_STORAGE_KEY = 'network_mapping_theme'
  var LOCALE_COOKIE = 'network_mapping_locale'
  var SUPPORTED_LOCALES = ['zh-CN', 'en']
  var COOKIE_MAX_AGE = 365 * 24 * 60 * 60
  var THEME_MODES = ['light', 'dark', 'system']

  var COPY = {
    'zh-CN': {
      experimental: '实验性',
      language: '语言',
      themeLabel: '外观主题',
      themeLight: '亮色',
      themeDark: '暗色',
      themeSystem: '跟随系统',
      themeTitlePrefix: '当前：',
      themeTitleSuffix: '；点击循环切换外观',
      requestIdLabel: '请求 ID：',
      home: '返回首页',
      back: '返回上一页',
      reload: '重新加载',
      statuses: {
        400: { title: '请求无效', message: '请求格式不正确或缺少必要参数，请检查后重试。' },
        403: { title: '禁止访问', message: '您没有权限访问当前页面或资源。' },
        404: { title: '页面未找到', message: '您访问的页面不存在，或已被移动和移除。' },
        405: { title: '请求方法不被允许', message: '当前页面不支持该请求方式。' },
        429: { title: '请求过于频繁', message: '您的访问频率超出限制，请稍后再试。' },
        500: { title: '服务器内部错误', message: '服务器处理请求时发生意外错误，请稍后重试。' },
        502: { title: '网关错误', message: '上游服务返回了无效响应，请稍后重试。' },
        503: { title: '服务暂不可用', message: '服务正在维护或暂时过载，请稍后重试。' },
        504: { title: '网关超时', message: '上游服务响应超时，请稍后重试。' }
      },
      fallback: { title: '访问出错', message: '处理您的请求时遇到错误，请稍后重试。' }
    },
    en: {
      experimental: 'Experimental',
      language: 'Language',
      themeLabel: 'Appearance theme',
      themeLight: 'Light',
      themeDark: 'Dark',
      themeSystem: 'System',
      themeTitlePrefix: 'Current: ',
      themeTitleSuffix: '; click to cycle theme',
      requestIdLabel: 'Request ID:',
      home: 'Back to Home',
      back: 'Go Back',
      reload: 'Reload',
      statuses: {
        400: { title: 'Bad Request', message: 'The request could not be understood due to invalid syntax or parameters.' },
        403: { title: 'Forbidden', message: 'You do not have permission to access this page or resource.' },
        404: { title: 'Page Not Found', message: 'The page you are looking for does not exist or has been moved.' },
        405: { title: 'Method Not Allowed', message: 'This page does not support the requested HTTP method.' },
        429: { title: 'Too Many Requests', message: 'You have sent too many requests in a short period. Please try again later.' },
        500: { title: 'Internal Server Error', message: 'The server encountered an unexpected error while processing your request. Please try again later.' },
        502: { title: 'Bad Gateway', message: 'The server received an invalid response from an upstream service. Please try again later.' },
        503: { title: 'Service Unavailable', message: 'The service is temporarily unavailable due to maintenance or high load. Please try again later.' },
        504: { title: 'Gateway Timeout', message: 'The upstream service did not respond in time. Please try again later.' }
      },
      fallback: { title: 'Request Error', message: 'An error occurred while processing your request. Please try again later.' }
    }
  }

  var listeners = new Set()
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : { matches: false, addEventListener: function () {} }
  function normalizeTheme(value) {
    return THEME_MODES.indexOf(value) !== -1 ? value : 'system'
  }
  var preference = 'system'
  try {
    preference = normalizeTheme(window.localStorage.getItem(THEME_STORAGE_KEY))
  } catch (e) {}

  function getTheme() {
    return preference === 'system' ? (media.matches ? 'dark' : 'light') : preference
  }

  function applyTheme() {
    var theme = getTheme()
    document.documentElement.dataset.theme = theme
    document.documentElement.style.colorScheme = theme
    listeners.forEach(function (listener) {
      listener({ preference: preference, theme: theme })
    })
  }

  var controller = {
    getPreference: function () { return preference },
    getTheme: getTheme,
    setPreference: function (value) {
      preference = normalizeTheme(value)
      try {
        window.localStorage.setItem(THEME_STORAGE_KEY, preference)
      } catch (e) {}
      applyTheme()
    },
    subscribe: function (listener) {
      listeners.add(listener)
      return function () { listeners.delete(listener) }
    }
  }
  window.cyberspaceMappingTheme = window.networkMappingTheme = controller

  if (media.addEventListener) {
    media.addEventListener('change', function () {
      if (preference === 'system') applyTheme()
    })
  }
  window.addEventListener('storage', function (event) {
    if (event.key !== THEME_STORAGE_KEY && event.key !== null) return
    try {
      if (event.storageArea && event.storageArea !== window.localStorage) return
    } catch (e) {
      return
    }
    preference = normalizeTheme(event.newValue)
    applyTheme()
  })
  applyTheme()

  function safeCookie() {
    try { return document.cookie || '' } catch (e) { return '' }
  }

  function readLocaleCookie() {
    var parts = safeCookie().split(';')
    for (var i = 0; i < parts.length; i++) {
      var trimmed = parts[i].trim()
      var eq = trimmed.indexOf('=')
      if (eq === -1) continue
      if (trimmed.slice(0, eq) !== LOCALE_COOKIE) continue
      try {
        var val = decodeURIComponent(trimmed.slice(eq + 1))
        if (SUPPORTED_LOCALES.indexOf(val) !== -1) return val
      } catch (e) {}
      return null
    }
    return null
  }

  function browserLocale() {
    var lang = (navigator.languages && navigator.languages[0]) || navigator.language || ''
    return /^zh(?:-|$)/i.test(lang) ? 'zh-CN' : 'en'
  }

  function preferredLocale() {
    return readLocaleCookie() || browserLocale()
  }

  function persistLocale(locale) {
    if (SUPPORTED_LOCALES.indexOf(locale) === -1) return
    var secure = window.location && window.location.protocol === 'https:' ? '; Secure' : ''
    try {
      document.cookie = LOCALE_COOKIE + '=' + encodeURIComponent(locale) + '; Path=/; Max-Age=' + COOKIE_MAX_AGE + '; SameSite=Lax' + secure
    } catch (e) {}
  }

  var currentLocale = document.documentElement.lang === 'en' ? 'en' : 'zh-CN'
  var lastCookie = readLocaleCookie()

  function updateThemeButton() {
    var btn = document.getElementById('theme-toggle')
    if (!btn) return
    var dict = COPY[currentLocale] || COPY['zh-CN']
    var labelMap = { light: dict.themeLight, dark: dict.themeDark, system: dict.themeSystem }
    var currentLabel = labelMap[preference] || dict.themeSystem
    btn.dataset.preference = preference
    btn.setAttribute('aria-label', dict.themeLabel)
    btn.setAttribute('title', dict.themeTitlePrefix + currentLabel + dict.themeTitleSuffix)
    var sr = document.getElementById('theme-sr')
    if (sr) sr.textContent = currentLabel
  }

  function applyLocale(locale) {
    currentLocale = SUPPORTED_LOCALES.indexOf(locale) !== -1 ? locale : 'zh-CN'
    var dict = COPY[currentLocale] || COPY['zh-CN']
    var statusCode = Number(document.documentElement.dataset.statusCode || 500)
    var customCopy = document.documentElement.dataset.customCopy === 'true'
    var entry = dict.statuses[statusCode] || dict.fallback

    document.documentElement.lang = currentLocale

    var badge = document.getElementById('experimental-badge')
    if (badge) badge.textContent = dict.experimental

    var langTrigger = document.getElementById('lang-trigger')
    if (langTrigger) langTrigger.setAttribute('aria-label', dict.language)

    var langMenu = document.getElementById('lang-menu')
    if (langMenu) langMenu.setAttribute('aria-label', dict.language)

    var langCurrent = document.getElementById('lang-current')
    if (langCurrent) langCurrent.textContent = currentLocale === 'en' ? 'English' : '简体中文'

    var options = document.querySelectorAll('.lang-option')
    for (var i = 0; i < options.length; i++) {
      var active = options[i].getAttribute('data-locale') === currentLocale
      options[i].classList.toggle('is-active', active)
      options[i].setAttribute('aria-checked', active ? 'true' : 'false')
    }

    var titleEl = document.getElementById('error-title')
    var msgEl = document.getElementById('error-message')
    if (!customCopy) {
      if (titleEl) titleEl.textContent = entry.title
      if (msgEl) msgEl.textContent = entry.message
      document.title = statusCode + ' · ' + entry.title + ' · Cyberspace Mapping'
    } else if (titleEl) {
      document.title = statusCode + ' · ' + titleEl.textContent + ' · Cyberspace Mapping'
    }

    var reqIdLabel = document.getElementById('request-id-label')
    if (reqIdLabel) reqIdLabel.textContent = dict.requestIdLabel

    var homeBtn = document.getElementById('action-home')
    if (homeBtn) homeBtn.textContent = dict.home

    var backBtn = document.getElementById('action-back')
    if (backBtn) backBtn.textContent = dict.back

    var reloadBtn = document.getElementById('action-reload')
    if (reloadBtn) reloadBtn.textContent = dict.reload

    updateThemeButton()
  }

  function syncLocale() {
    var saved = readLocaleCookie()
    if (saved !== lastCookie) {
      lastCookie = saved
      applyLocale(preferredLocale())
    }
  }

  function initDom() {
    var saved = readLocaleCookie()
    if (saved && saved !== currentLocale) {
      applyLocale(saved)
    } else {
      updateThemeButton()
    }

    controller.subscribe(updateThemeButton)

    var themeBtn = document.getElementById('theme-toggle')
    if (themeBtn) {
      themeBtn.addEventListener('click', function () {
        var nextIndex = (THEME_MODES.indexOf(preference) + 1) % THEME_MODES.length
        controller.setPreference(THEME_MODES[nextIndex])
      })
    }

    var langTrigger = document.getElementById('lang-trigger')
    var langMenu = document.getElementById('lang-menu')
    function setMenuOpen(open) {
      if (!langTrigger || !langMenu) return
      langTrigger.setAttribute('aria-expanded', open ? 'true' : 'false')
      if (open) langMenu.removeAttribute('hidden')
      else langMenu.setAttribute('hidden', '')
    }

    if (langTrigger && langMenu) {
      langTrigger.addEventListener('click', function (event) {
        event.stopPropagation()
        setMenuOpen(langMenu.hasAttribute('hidden'))
      })

      var options = langMenu.querySelectorAll('.lang-option')
      for (var i = 0; i < options.length; i++) {
        options[i].addEventListener('click', function () {
          var nextLocale = this.getAttribute('data-locale')
          if (nextLocale) {
            persistLocale(nextLocale)
            lastCookie = readLocaleCookie()
            applyLocale(nextLocale)
          }
          setMenuOpen(false)
        })
      }

      document.addEventListener('click', function (event) {
        if (!langMenu.hasAttribute('hidden') && !langMenu.contains(event.target) && !langTrigger.contains(event.target)) {
          setMenuOpen(false)
        }
      })

      document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape' && !langMenu.hasAttribute('hidden')) {
          setMenuOpen(false)
          langTrigger.focus()
        }
      })
    }

    var reloadBtn = document.querySelector('[data-action="reload"]')
    if (reloadBtn) {
      reloadBtn.addEventListener('click', function () {
        window.location.reload()
      })
    }

    var backBtn = document.querySelector('[data-action="back"]')
    if (backBtn) {
      backBtn.addEventListener('click', function () {
        if (window.history.length > 1) {
          window.history.back()
        } else {
          window.location.assign('/')
        }
      })
    }

    window.addEventListener('focus', syncLocale)
    window.addEventListener('pageshow', syncLocale)
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible') syncLocale()
    })
    if (window.cookieStore && window.cookieStore.addEventListener) {
      window.cookieStore.addEventListener('change', syncLocale)
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initDom)
  } else {
    initDom()
  }
})()
