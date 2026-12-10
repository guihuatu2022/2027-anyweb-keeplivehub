// 通用 UI 工具：DOM 构建、格式化、Toast、弹窗与 Turnstile 封装。
// 所有动态内容一律通过 textContent 写入，绝不拼接 innerHTML，从根上规避 XSS。

const BEIJING_FORMATTER = new Intl.DateTimeFormat('zh-CN', {
  timeZone: 'Asia/Shanghai',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false
});

const STATUS_LABELS = {
  pending: '待执行',
  queued: '排队中',
  running: '运行中',
  success: '成功',
  failed: '失败',
  disabled: '已停用'
};

const ACCOUNT_STATUS_LABELS = {
  pending: '待执行',
  running: '运行中',
  success: '正常',
  failed: '失败',
  disabled: '已停用'
};

const STAGE_LABELS = {
  queue: '排队中',
  launch: '启动浏览器',
  navigate: '打开登录页',
  detect: '嗅探验证码',
  captcha: '打码中',
  login: '登录中',
  two_factor: '两步验证',
  verify: '校验登录结果',
  browse: '只读浏览',
  screenshot: '保存失败截图',
  cleanup: '清理浏览器',
  done: '完成'
};

const SITE_LABELS = {
  x10: 'x10Hosting',
  alwaysdata: 'Alwaysdata',
  custom: '自定义站点'
};

const CAPTCHA_LABELS = {
  recaptcha_v2: 'reCAPTCHA v2',
  recaptcha_v3: 'reCAPTCHA v3',
  turnstile: 'Cloudflare Turnstile',
  hcaptcha: 'hCaptcha'
};

const TRIGGER_LABELS = {
  schedule: '定时调度',
  manual: '立即测试'
};

export function el(tag, attrs, children) {
  const node = document.createElement(tag);
  if (attrs) {
    Object.keys(attrs).forEach((key) => {
      const value = attrs[key];
      if (value === null || value === undefined || value === false) {
        return;
      }
      if (key === 'class') {
        node.className = value;
      } else if (key === 'text') {
        node.textContent = value;
      } else if (key === 'dataset') {
        Object.assign(node.dataset, value);
      } else if (key.indexOf('on') === 0) {
        // 严格禁止内联事件属性，事件必须通过 addEventListener 绑定。
        return;
      } else if (value === true) {
        node.setAttribute(key, '');
      } else {
        node.setAttribute(key, String(value));
      }
    });
  }
  appendChildren(node, children);
  return node;
}

export function appendChildren(node, children) {
  if (children === null || children === undefined) {
    return node;
  }
  const list = Array.isArray(children) ? children : [children];
  list.forEach((child) => {
    if (child === null || child === undefined || child === false) {
      return;
    }
    if (typeof child === 'string' || typeof child === 'number') {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  });
  return node;
}

export function clear(node) {
  if (!node) {
    return;
  }
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function setText(id, value) {
  const node = document.getElementById(id);
  if (node) {
    node.textContent = value === undefined || value === null || value === '' ? '—' : String(value);
  }
}

export function setHidden(id, hidden) {
  const node = document.getElementById(id);
  if (node) {
    node.hidden = !!hidden;
  }
}

export function show(element, visible) {
  if (element) {
    element.hidden = !visible;
  }
}

export function formatBeijing(unixSeconds) {
  const value = Number(unixSeconds);
  if (!value || Number.isNaN(value) || value <= 0) {
    return '—';
  }
  const date = new Date(value * 1000);
  if (Number.isNaN(date.getTime())) {
    return '—';
  }
  return BEIJING_FORMATTER.format(date).replaceAll('/', '-');
}

export function formatDuration(seconds) {
  const value = Number(seconds);
  if (!value || Number.isNaN(value) || value <= 0) {
    return '—';
  }
  if (value < 60) {
    return value + ' 秒';
  }
  const minutes = Math.floor(value / 60);
  const rest = value % 60;
  if (minutes < 60) {
    return rest === 0 ? minutes + ' 分钟' : minutes + ' 分 ' + rest + ' 秒';
  }
  const hours = Math.floor(minutes / 60);
  const minuteRest = minutes % 60;
  return hours + ' 小时 ' + minuteRest + ' 分';
}

export function statusLabel(status, kind) {
  const map = kind === 'account' ? ACCOUNT_STATUS_LABELS : STATUS_LABELS;
  return map[status] || status || '未知';
}

export function statusPill(status, kind) {
  const label = statusLabel(status, kind);
  return el('span', { class: 'pill pill-' + (status || 'queued'), text: label });
}

export function stageLabel(stage) {
  return STAGE_LABELS[stage] || stage || '';
}

export function siteLabel(site) {
  return SITE_LABELS[site] || site || '自定义站点';
}

export function captchaLabel(type) {
  return CAPTCHA_LABELS[type] || '未检测到人机验证';
}

export function triggerLabel(trigger) {
  return TRIGGER_LABELS[trigger] || trigger || '';
}

export function errorMessage(error) {
  if (!error) {
    return '未知错误';
  }
  if (error.message) {
    return error.message;
  }
  return String(error);
}

let toastTimer = null;

export function toast(message, kind) {
  const node = document.getElementById('toast');
  if (!node) {
    return;
  }
  node.textContent = message;
  node.className = 'toast' + (kind ? ' toast-' + kind : '');
  node.hidden = false;
  if (toastTimer) {
    window.clearTimeout(toastTimer);
  }
  toastTimer = window.setTimeout(() => {
    node.hidden = true;
  }, 3600);
}

export function openDialog(id) {
  const dialog = document.getElementById(id);
  if (!dialog) {
    return null;
  }
  if (typeof dialog.showModal === 'function') {
    if (!dialog.open) {
      dialog.showModal();
    }
  } else {
    dialog.setAttribute('open', '');
  }
  return dialog;
}

export function closeDialog(id) {
  const dialog = document.getElementById(id);
  if (!dialog) {
    return;
  }
  if (typeof dialog.close === 'function' && dialog.open) {
    dialog.close();
  } else {
    dialog.removeAttribute('open');
  }
}

export function bindDialogCloseButtons(root) {
  const scope = root || document;
  scope.querySelectorAll('[data-close-dialog]').forEach((button) => {
    if (button.dataset.boundClose === '1') {
      return;
    }
    button.dataset.boundClose = '1';
    button.addEventListener('click', () => {
      closeDialog(button.getAttribute('data-close-dialog'));
    });
  });
}

export async function withBusy(button, busyText, task) {
  if (!button) {
    return task();
  }
  const original = button.textContent;
  button.disabled = true;
  button.textContent = busyText || '处理中…';
  try {
    return await task();
  } finally {
    button.disabled = false;
    button.textContent = original;
  }
}

export function showFormError(id, message) {
  const node = document.getElementById(id);
  if (!node) {
    return;
  }
  if (!message) {
    node.hidden = true;
    node.textContent = '';
    return;
  }
  node.textContent = message;
  node.hidden = false;
}

export function readValue(id) {
  const node = document.getElementById(id);
  return node ? String(node.value || '').trim() : '';
}

export function readRawValue(id) {
  const node = document.getElementById(id);
  return node ? String(node.value || '') : '';
}

export function readNumber(id, fallback) {
  const raw = readValue(id);
  if (raw === '') {
    return fallback;
  }
  const value = Number(raw);
  return Number.isFinite(value) ? value : fallback;
}

export function readChecked(id) {
  const node = document.getElementById(id);
  return !!(node && node.checked);
}

export function writeValue(id, value) {
  const node = document.getElementById(id);
  if (node) {
    node.value = value === undefined || value === null ? '' : String(value);
  }
}

export function writeChecked(id, value) {
  const node = document.getElementById(id);
  if (node) {
    node.checked = !!value;
  }
}

/* ------------------------------ Turnstile ------------------------------ */

const TURNSTILE_SCRIPT = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

let turnstileAllowedByConfig = false;

export function setTurnstileAllowed(value) {
  turnstileAllowedByConfig = !!value;
}

// CSP 是否允许加载 Cloudflare 脚本：后台已启用 Turnstile，
// 或页面带上了首次配置用的 ?turnstile_setup=1 标记。
export function turnstileAllowed() {
  if (turnstileAllowedByConfig) {
    return true;
  }
  try {
    return new URLSearchParams(window.location.search).get('turnstile_setup') === '1';
  } catch (error) {
    return false;
  }
}

export function loadTurnstileScript() {
  if (window.turnstile) {
    return Promise.resolve(window.turnstile);
  }
  return new Promise((resolve, reject) => {
    const existing = document.querySelector('script[data-anyweb-turnstile]');
    if (existing) {
      existing.addEventListener('load', () => resolve(window.turnstile));
      existing.addEventListener('error', () => reject(new Error('Turnstile 脚本加载失败')));
      return;
    }
    const script = document.createElement('script');
    script.src = TURNSTILE_SCRIPT;
    script.async = true;
    script.defer = true;
    script.dataset.anywebTurnstile = '1';
    script.addEventListener('load', () => {
      if (window.turnstile) {
        resolve(window.turnstile);
      } else {
        reject(new Error('Turnstile 脚本已加载但未初始化'));
      }
    });
    script.addEventListener('error', () => {
      reject(new Error('Turnstile 脚本被 CSP 拦截或网络不可用'));
    });
    document.head.appendChild(script);
  });
}

export async function renderTurnstile(slot, siteKey, onToken, onError) {
  const turnstile = await loadTurnstileScript();
  clear(slot);
  const widgetId = turnstile.render(slot, {
    sitekey: siteKey,
    callback: (value) => {
      if (onToken) {
        onToken(value || '');
      }
    },
    'expired-callback': () => {
      if (onToken) {
        onToken('');
      }
    },
    'error-callback': () => {
      if (onToken) {
        onToken('');
      }
      if (onError) {
        onError('人机验证组件加载失败，请检查 Site Key 与域名配置');
      }
    }
  });
  return widgetId;
}

export function resetTurnstile(widgetId) {
  if (window.turnstile && widgetId !== null && widgetId !== undefined) {
    try {
      window.turnstile.reset(widgetId);
    } catch (error) {
      /* ignore */
    }
  }
}

export function removeTurnstile(widgetId) {
  if (window.turnstile && widgetId !== null && widgetId !== undefined) {
    try {
      window.turnstile.remove(widgetId);
    } catch (error) {
      /* ignore */
    }
  }
}
