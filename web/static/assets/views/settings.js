// 全局设置：管理员密码、会话超时、Cloudflare Turnstile（先验后存）、
// 打码平台（一键查余额）、SMTP（一键发测试邮件）。

import { api } from '../api.js';
import {
  errorMessage,
  readChecked,
  readNumber,
  readRawValue,
  readValue,
  removeTurnstile,
  renderTurnstile,
  setHidden,
  setText,
  showFormError,
  toast,
  turnstileAllowed,
  withBusy,
  writeChecked,
  writeValue
} from '../ui.js';

const KEYS = {
  provider: 'captcha.provider',
  apiKey: 'captcha.api_key',
  threshold: 'captcha.low_balance_threshold',
  smtpHost: 'smtp.host',
  smtpPort: 'smtp.port',
  smtpEncryption: 'smtp.encryption',
  smtpUsername: 'smtp.username',
  smtpPassword: 'smtp.password',
  smtpFrom: 'smtp.from',
  smtpTo: 'smtp.to',
  notifyPolicy: 'notify.policy'
};

let bound = false;
let snapshot = {
  items: [],
  session_idle_minutes: 20,
  session_idle_min: 5,
  session_idle_max: 120,
  turnstile: {}
};
let settingsMap = {};
let verifyWidgetId = null;
let verifyToken = '';

function setHint(id, message) {
  const node = document.getElementById(id);
  if (node) {
    node.textContent = message || '';
  }
}

function setStatePill(id, text, kind) {
  const node = document.getElementById(id);
  if (!node) {
    return;
  }
  node.className = 'pill ' + (kind || 'pill-queued');
  node.textContent = text;
}

function itemValue(key, fallback) {
  const item = settingsMap[key];
  if (!item) {
    return fallback;
  }
  if (item.sensitive) {
    return fallback;
  }
  return item.value === undefined || item.value === null || item.value === '' ? fallback : item.value;
}

function itemHint(key) {
  const item = settingsMap[key];
  if (!item || !item.sensitive) {
    return '';
  }
  return item.configured ? '已加密保存（' + item.masked + '），留空表示保持不变。' : '尚未配置。';
}

function paint() {
  const turnstile = snapshot.turnstile || {};

  writeValue('session-idle', snapshot.session_idle_minutes || 20);

  writeChecked('turnstile-enabled', !!turnstile.enabled);
  writeValue('turnstile-site-key', turnstile.site_key || '');
  writeValue('turnstile-secret-key', '');
  writeChecked('turnstile-bypass', turnstile.bypass_loopback !== false);
  setHint(
    'turnstile-secret-hint',
    turnstile.secret_configured
      ? 'Secret Key 已加密保存，留空表示保持不变；修改密钥需要重新完成一次验证。'
      : '尚未配置 Secret Key，启用 Turnstile 前必须填写。'
  );
  if (turnstile.disabled_by_flag) {
    setStatePill('turnstile-state', '急救开关已跳过', 'pill-pending');
  } else if (turnstile.enabled) {
    setStatePill('turnstile-state', '已启用', 'pill-success');
  } else {
    setStatePill('turnstile-state', '未启用', 'pill-queued');
  }
  setText(
    'turnstile-verify-hint',
    '点击下方「加载验证组件」，使用上方 Site Key 渲染验证框；验证通过后才能保存启用状态。'
  );
  verifyToken = '';
  if (verifyWidgetId !== null) {
    removeTurnstile(verifyWidgetId);
    verifyWidgetId = null;
  }

  writeValue('captcha-provider', itemValue(KEYS.provider, '2captcha'));
  writeValue('captcha-api-key', '');
  writeValue('captcha-threshold', itemValue(KEYS.threshold, '0.50'));
  setHint('captcha-key-hint', itemHint(KEYS.apiKey));
  const captchaConfigured = !!(settingsMap[KEYS.apiKey] && settingsMap[KEYS.apiKey].configured);
  setStatePill(
    'captcha-state',
    captchaConfigured ? '已配置 ' + itemValue(KEYS.provider, '2captcha') : '未配置',
    captchaConfigured ? 'pill-success' : 'pill-queued'
  );

  writeValue('smtp-host', itemValue(KEYS.smtpHost, ''));
  writeValue('smtp-port', itemValue(KEYS.smtpPort, '465'));
  writeValue('smtp-encryption', itemValue(KEYS.smtpEncryption, 'ssl'));
  writeValue('smtp-username', itemValue(KEYS.smtpUsername, ''));
  writeValue('smtp-password', '');
  writeValue('smtp-from', itemValue(KEYS.smtpFrom, ''));
  writeValue('smtp-to', itemValue(KEYS.smtpTo, ''));
  writeValue('smtp-policy', itemValue(KEYS.notifyPolicy, 'all'));
  setHint('smtp-password-hint', itemHint(KEYS.smtpPassword));
  const smtpConfigured = !!itemValue(KEYS.smtpHost, '') && !!itemValue(KEYS.smtpTo, '');
  setStatePill('smtp-state', smtpConfigured ? '已配置' : '未配置', smtpConfigured ? 'pill-success' : 'pill-queued');
}

async function load() {
  snapshot = await api.settings();
  const items = Array.isArray(snapshot.items) ? snapshot.items : [];
  settingsMap = {};
  items.forEach((item) => {
    settingsMap[item.key] = item;
  });
  paint();
}

/* ------------------------------ 密码 ------------------------------ */

async function handlePasswordSubmit(event) {
  event.preventDefault();
  showFormError('password-error', '');
  const oldPassword = readRawValue('password-old');
  const newPassword = readRawValue('password-new');
  const confirmPassword = readRawValue('password-confirm');

  if (!oldPassword || !newPassword) {
    showFormError('password-error', '请填写当前密码与新密码');
    return;
  }
  if (newPassword !== confirmPassword) {
    showFormError('password-error', '两次输入的新密码不一致');
    return;
  }
  if (newPassword.length < 10) {
    showFormError('password-error', '新密码至少需要 10 位字符');
    return;
  }

  const button = event.target.querySelector('button[type="submit"]');
  await withBusy(button, '提交中…', async () => {
    try {
      await api.changePassword(oldPassword, newPassword);
      toast('密码已修改，请重新登录', 'ok');
      document.dispatchEvent(new CustomEvent('anyweb:logout'));
    } catch (error) {
      showFormError('password-error', errorMessage(error));
    }
  });
}

/* ------------------------------ 会话 ------------------------------ */

async function handleSessionSubmit(event) {
  event.preventDefault();
  const minutes = readNumber('session-idle', 20);
  if (!Number.isInteger(minutes) || minutes < 5 || minutes > 120) {
    toast('会话空闲超时必须是 5~120 之间的整数分钟', 'error');
    return;
  }
  const button = event.target.querySelector('button[type="submit"]');
  await withBusy(button, '保存中…', async () => {
    try {
      await api.updateSettings({ session_idle_minutes: minutes });
      toast('会话空闲超时已保存', 'ok');
      await load();
    } catch (error) {
      toast(errorMessage(error), 'error');
    }
  });
}

/* ------------------------------ Turnstile ------------------------------ */

async function loadVerifyWidget() {
  if (!turnstileAllowed()) {
    // 当前页面 CSP 尚未放行 Cloudflare 脚本：带首次配置标记重载页面。
    window.location.replace('/?turnstile_setup=1#/settings');
    return;
  }
  const siteKey = readValue('turnstile-site-key') || ((snapshot.turnstile || {}).site_key || '');
  if (!siteKey) {
    setHint('turnstile-verify-hint', '请先填写 Site Key，再加载验证组件。');
    return;
  }
  const slot = document.getElementById('turnstile-verify-slot');
  if (!slot) {
    return;
  }
  if (verifyWidgetId !== null) {
    removeTurnstile(verifyWidgetId);
    verifyWidgetId = null;
  }
  verifyToken = '';
  try {
    verifyWidgetId = await renderTurnstile(
      slot,
      siteKey,
      (token) => {
        verifyToken = token;
        setHint(
          'turnstile-verify-hint',
          token ? '验证通过，现在可以保存配置了。' : '验证已失效，请重新点击验证框。'
        );
      },
      (message) => {
        setHint('turnstile-verify-hint', message);
      }
    );
    setHint('turnstile-verify-hint', '请在下方验证组件中完成一次真实验证。');
  } catch (error) {
    setHint('turnstile-verify-hint', errorMessage(error));
  }
}

async function handleTurnstileSubmit(event) {
  event.preventDefault();
  showFormError('turnstile-error', '');

  const enabled = readChecked('turnstile-enabled');
  const siteKey = readValue('turnstile-site-key');
  const secretKey = readRawValue('turnstile-secret-key');
  const bypass = readChecked('turnstile-bypass');
  const current = snapshot.turnstile || {};

  const siteKeyChanged = siteKey !== (current.site_key || '');
  const needsVerify = enabled && (siteKeyChanged || secretKey !== '' || !current.enabled);
  if (needsVerify && !verifyToken) {
    showFormError(
      'turnstile-error',
      '启用或修改密钥前，请先点击「加载验证组件」并完成一次真实验证（先验后存）。'
    );
    return;
  }

  const button = event.target.querySelector('button[type="submit"]');
  await withBusy(button, '保存中…', async () => {
    try {
      await api.updateSettings({
        turnstile: {
          enabled: enabled,
          site_key: siteKey,
          secret_key: secretKey,
          bypass_loopback: bypass,
          turnstile_token: verifyToken
        }
      });
      toast('Turnstile 配置已保存', 'ok');
      await load();
      // 配置变化会影响页面 CSP（是否放行 Cloudflare 脚本）与登录页组件，
      // 保存后重载一次页面，确保后续请求拿到最新的安全策略与配置。
      window.setTimeout(() => {
        window.location.reload();
      }, 700);
    } catch (error) {
      showFormError('turnstile-error', errorMessage(error));
    }
  });
}

/* ------------------------------ 打码平台 ------------------------------ */

async function handleCaptchaSubmit(event) {
  event.preventDefault();
  const provider = readValue('captcha-provider');
  const apiKey = readRawValue('captcha-api-key');
  const threshold = readNumber('captcha-threshold', 0.5);
  if (threshold < 0 || threshold > 1000) {
    toast('低余额阈值必须在 0~1000 之间', 'error');
    return;
  }
  const button = event.target.querySelector('button[type="submit"]');
  await withBusy(button, '保存中…', async () => {
    try {
      await api.updateSettings({
        captcha: {
          provider: provider,
          api_key: apiKey,
          low_balance_threshold: threshold
        }
      });
      toast('打码平台配置已保存', 'ok');
      await load();
    } catch (error) {
      toast(errorMessage(error), 'error');
    }
  });
}

async function queryBalance() {
  const node = document.getElementById('captcha-balance-result');
  if (node) {
    node.textContent = '查询中…';
  }
  try {
    const result = await api.captchaBalance();
    let message = '';
    if (!result.configured) {
      message = '尚未配置 API Key';
    } else if (result.error) {
      message = '查询失败：' + result.error;
    } else {
      message =
        '当前余额 ' +
        Number(result.balance || 0).toFixed(2) +
        ' ' +
        (result.currency || 'USD') +
        (result.low_balance ? '（低于阈值 ' + Number(result.low_balance_threshold || 0).toFixed(2) + '）' : '');
    }
    if (node) {
      node.textContent = message;
    }
  } catch (error) {
    if (node) {
      node.textContent = '查询失败：' + errorMessage(error);
    }
  }
}

/* ------------------------------ SMTP ------------------------------ */

async function handleSMTPSubmit(event) {
  event.preventDefault();
  showFormError('smtp-error', '');

  const port = readNumber('smtp-port', 465);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    showFormError('smtp-error', 'SMTP 端口必须是 1~65535 之间的整数');
    return;
  }

  const button = event.target.querySelector('button[type="submit"]');
  await withBusy(button, '保存中…', async () => {
    try {
      await api.updateSettings({
        smtp: {
          host: readValue('smtp-host'),
          port: port,
          encryption: readValue('smtp-encryption'),
          username: readValue('smtp-username'),
          password: readRawValue('smtp-password'),
          from: readValue('smtp-from'),
          to: readValue('smtp-to'),
          notify_policy: readValue('smtp-policy')
        }
      });
      toast('SMTP 配置已保存', 'ok');
      await load();
    } catch (error) {
      showFormError('smtp-error', errorMessage(error));
    }
  });
}

async function sendTestEmail() {
  const node = document.getElementById('smtp-test-result');
  if (node) {
    node.textContent = '发送中…';
  }
  try {
    await api.sendTestEmail();
    if (node) {
      node.textContent = '测试邮件已发送，请检查收件箱（含垃圾箱）';
    }
    toast('测试邮件已发送', 'ok');
  } catch (error) {
    if (node) {
      node.textContent = '发送失败：' + errorMessage(error);
    }
    toast(errorMessage(error), 'error');
  }
}

/* ------------------------------ 绑定 ------------------------------ */

function bindOnce() {
  if (bound) {
    return;
  }
  bound = true;

  const passwordForm = document.getElementById('password-form');
  if (passwordForm) {
    passwordForm.addEventListener('submit', handlePasswordSubmit);
  }
  const sessionForm = document.getElementById('session-form');
  if (sessionForm) {
    sessionForm.addEventListener('submit', handleSessionSubmit);
  }
  const turnstileForm = document.getElementById('turnstile-form');
  if (turnstileForm) {
    turnstileForm.addEventListener('submit', handleTurnstileSubmit);
  }
  const turnstileLoad = document.getElementById('turnstile-load');
  if (turnstileLoad) {
    turnstileLoad.addEventListener('click', () => {
      loadVerifyWidget().catch((error) => setHint('turnstile-verify-hint', errorMessage(error)));
    });
  }
  const captchaForm = document.getElementById('captcha-form');
  if (captchaForm) {
    captchaForm.addEventListener('submit', handleCaptchaSubmit);
  }
  const balanceButton = document.getElementById('captcha-balance-btn');
  if (balanceButton) {
    balanceButton.addEventListener('click', () => {
      queryBalance().catch(() => undefined);
    });
  }
  const smtpForm = document.getElementById('smtp-form');
  if (smtpForm) {
    smtpForm.addEventListener('submit', handleSMTPSubmit);
  }
  const testButton = document.getElementById('smtp-test-btn');
  if (testButton) {
    testButton.addEventListener('click', () => {
      sendTestEmail().catch(() => undefined);
    });
  }
  const refresh = document.getElementById('settings-refresh');
  if (refresh) {
    refresh.addEventListener('click', () => {
      load().catch((error) => toast(errorMessage(error), 'error'));
    });
  }
}

export async function render() {
  bindOnce();
  await load();
  setHidden('turnstile-verify-slot', false);
}
