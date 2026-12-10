// 登录视图：动态适配 Cloudflare Turnstile，令牌只写入 sessionStorage。

import { api, setToken } from '../api.js';
import {
  errorMessage,
  removeTurnstile,
  renderTurnstile,
  resetTurnstile,
  setHidden,
  withBusy
} from '../ui.js';

let bound = false;
let config = null;
let onSuccess = null;
let widgetId = null;
let widgetSiteKey = '';
let turnstileToken = '';
let noticeMessage = '';

function turnstileState() {
  const value = config && config.turnstile ? config.turnstile : null;
  return value || { turnstile_enabled: false, site_key: '', bypass_applied: false, disabled_by_flag: false };
}

function showError(message) {
  const node = document.getElementById('login-error');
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

function setEnvHint(message) {
  const node = document.getElementById('login-env-hint');
  if (node) {
    node.textContent = message || '';
  }
}

function setTurnstileHint(message) {
  const node = document.getElementById('login-turnstile-hint');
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

async function mountTurnstile(siteKey) {
  if (!siteKey) {
    setTurnstileHint('后台已启用 Turnstile，但未配置 Site Key，请联系管理员修复。');
    return;
  }
  setHidden('login-turnstile-wrap', false);
  if (widgetId !== null && widgetSiteKey === siteKey) {
    return;
  }
  if (widgetId !== null) {
    removeTurnstile(widgetId);
    widgetId = null;
  }
  const slot = document.getElementById('login-turnstile');
  try {
    widgetId = await renderTurnstile(
      slot,
      siteKey,
      (token) => {
        turnstileToken = token;
        if (token) {
          setTurnstileHint('');
        }
      },
      (message) => {
        setTurnstileHint(message);
      }
    );
    widgetSiteKey = siteKey;
  } catch (error) {
    setTurnstileHint(errorMessage(error));
  }
}

function applyConfig() {
  const turnstile = turnstileState();
  let hint = '';
  if (!config) {
    hint = '无法获取服务器配置，请确认服务已启动后刷新页面。';
  } else if (turnstile.disabled_by_flag) {
    hint = '已启用急救开关 --disable-turnstile：登录将跳过 Turnstile 校验。';
  } else if (turnstile.bypass_applied) {
    hint = '检测到 SSH 隧道本机直连，Turnstile 已自动免检。';
  } else if (turnstile.turnstile_enabled) {
    hint = '后台已启用 Turnstile，请先完成人机验证再登录。';
  } else {
    hint = '提示：可通过 SSH 隧道访问 127.0.0.1:18080，无需暴露公网。';
  }
  setEnvHint(noticeMessage ? noticeMessage + ' ' + hint : hint);

  if (turnstile.turnstile_enabled && turnstile.site_key) {
    mountTurnstile(turnstile.site_key);
  } else {
    setHidden('login-turnstile-wrap', true);
  }
}

async function handleSubmit(event) {
  event.preventDefault();
  showError('');

  const username = String((document.getElementById('login-username') || {}).value || '').trim();
  const password = String((document.getElementById('login-password') || {}).value || '');
  const button = document.getElementById('login-submit');
  const turnstile = turnstileState();

  if (!username || !password) {
    showError('请输入管理员账号与密码');
    return;
  }
  if (turnstile.turnstile_enabled && !turnstileToken) {
    showError('请先完成人机验证');
    return;
  }

  await withBusy(button, '登录中…', async () => {
    try {
      const result = await api.login(username, password, turnstileToken);
      setToken(result.token);
      const passwordNode = document.getElementById('login-password');
      if (passwordNode) {
        passwordNode.value = '';
      }
      if (onSuccess) {
        await onSuccess(result);
      }
    } catch (error) {
      showError(errorMessage(error));
      turnstileToken = '';
      if (turnstile.turnstile_enabled) {
        resetTurnstile(widgetId);
      }
    }
  });
}

export function init(options) {
  const settings = options || {};
  config = settings.config || null;
  onSuccess = settings.onSuccess || null;

  const form = document.getElementById('login-form');
  if (form && !bound) {
    form.addEventListener('submit', handleSubmit);
    bound = true;
  }

  showError('');
  turnstileToken = '';

  noticeMessage = settings.notice || '';
  applyConfig();

  const usernameNode = document.getElementById('login-username');
  if (usernameNode && !usernameNode.value) {
    usernameNode.focus();
  }
}
