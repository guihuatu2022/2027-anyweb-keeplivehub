// 保活账号管理：列表、新增/编辑（基础项直出 + 进阶项折叠）、启停、删除、
// 以及「立即测试」的实时进度短轮询。

import { api } from '../api.js';
import {
  clear,
  closeDialog,
  el,
  errorMessage,
  openDialog,
  readChecked,
  readNumber,
  readRawValue,
  readValue,
  setHidden,
  setText,
  showFormError,
  siteLabel,
  stageLabel,
  statusPill,
  toast,
  withBusy,
  writeChecked,
  writeValue
} from '../ui.js';

let bound = false;
let accounts = [];
let pollTimer = null;
let pollTaskId = '';
let seenStages = [];

const SITE_DEFAULTS = {
  x10: {
    loginUrl: 'https://x10hosting.com/login',
    loginMode: 'two_step',
    intervalDays: 15,
    whitelist: ['x10hosting.com/panel', 'x10hosting.com/services', 'x10hosting.com/account']
  },
  alwaysdata: {
    loginUrl: 'https://admin.alwaysdata.com/login/',
    loginMode: 'single',
    intervalDays: 60,
    whitelist: [
      'admin.alwaysdata.com/dashboard',
      'admin.alwaysdata.com/site/',
      'admin.alwaysdata.com/database/',
      'admin.alwaysdata.com/domain/'
    ]
  },
  custom: {
    loginUrl: '',
    loginMode: 'single',
    intervalDays: 30,
    whitelist: []
  }
};

const STAGE_PROGRESS = {
  queue: 5,
  launch: 15,
  navigate: 25,
  detect: 32,
  captcha: 45,
  login: 60,
  two_factor: 70,
  verify: 82,
  browse: 90,
  screenshot: 95,
  cleanup: 98,
  done: 100
};

function stopPolling() {
  if (pollTimer) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
  pollTaskId = '';
}

function paintTable() {
  const body = document.getElementById('accounts-body');
  clear(body);
  setHidden('accounts-empty', accounts.length !== 0);

  accounts.forEach((account) => {
    const status = account.enabled ? account.last_status || 'pending' : 'disabled';
    const actions = el('div', { class: 'cell-actions' }, [
      actionButton('立即测试', () => {
        startTest(account).catch((error) => toast(errorMessage(error), 'error'));
      }),
      actionButton('编辑', () => openAccountDialog(account)),
      actionButton(account.enabled ? '停用' : '启用', () => {
        toggleAccount(account).catch((error) => toast(errorMessage(error), 'error'));
      }),
      actionButton(
        '删除',
        () => {
          removeAccount(account).catch((error) => toast(errorMessage(error), 'error'));
        },
        'danger'
      )
    ]);

    body.appendChild(
      el('tr', null, [
        el('td', null, [
          el('div', { class: 'cell-title', text: account.name || '未命名账号' }),
          el('div', { class: 'cell-sub', text: account.username || '' })
        ]),
        el('td', null, [
          el('div', { text: siteLabel(account.site) }),
          el('div', { class: 'cell-sub', text: account.login_mode === 'two_step' ? '两步登录' : '单步登录' })
        ]),
        el('td', null, [statusPill(status, 'account')]),
        el('td', null, [el('span', { text: account.last_run_at_text || '—' })]),
        el('td', null, [
          el('span', { text: account.next_run_at_text || '未排期' }),
          el('div', {
            class: 'cell-sub',
            text: '周期 ' + account.interval_days + ' 天 ± ' + account.interval_jitter_hours + ' 小时'
          })
        ]),
        el('td', null, [actions])
      ])
    );
  });
}

function actionButton(label, handler, kind) {
  const button = el('button', {
    class: 'btn-link' + (kind === 'danger' ? ' danger' : ''),
    type: 'button',
    text: label
  });
  button.addEventListener('click', handler);
  return button;
}

async function reload() {
  const payload = await api.accounts();
  accounts = Array.isArray(payload.items) ? payload.items : [];
  paintTable();
}

async function toggleAccount(account) {
  await api.setAccountEnabled(account.id, !account.enabled);
  toast(account.enabled ? '账号已停用' : '账号已启用', 'ok');
  await reload();
}

async function removeAccount(account) {
  const confirmed = window.confirm(
    '确定删除账号「' + (account.name || '') + '」吗？历史执行日志会保留。'
  );
  if (!confirmed) {
    return;
  }
  await api.deleteAccount(account.id);
  toast('账号已删除', 'ok');
  await reload();
}

/* ------------------------------ 表单 ------------------------------ */

function setHint(id, message) {
  const node = document.getElementById(id);
  if (node) {
    node.textContent = message || '';
  }
}

function setPlaceholder(id, message) {
  const node = document.getElementById(id);
  if (node) {
    node.placeholder = message || '';
  }
}

function openAccountDialog(account) {
  const isEdit = !!account;
  const defaults = SITE_DEFAULTS.custom;

  setText('account-dialog-title', isEdit ? '编辑保活账号' : '新增保活账号');
  writeValue('account-id', isEdit ? account.id : '');
  writeValue('account-name', isEdit ? account.name : '');
  writeValue('account-site', isEdit ? account.site : 'custom');
  writeChecked('account-enabled', isEdit ? !!account.enabled : true);
  writeValue('account-login-url', isEdit ? account.login_url : defaults.loginUrl);
  writeValue('account-login-mode', isEdit ? account.login_mode : defaults.loginMode);
  writeValue('account-username', isEdit ? account.username : '');
  writeValue('account-password', '');
  writeValue('account-totp', '');
  writeValue('account-interval-days', isEdit ? account.interval_days : defaults.intervalDays);
  writeValue('account-jitter', isEdit ? account.interval_jitter_hours : 6);
  writeValue('account-browse-min', isEdit ? account.browse_min_seconds : 30);
  writeValue('account-browse-max', isEdit ? account.browse_max_seconds : 600);
  writeValue('account-notify-policy', isEdit ? account.notify_policy : 'all');

  const selectors = (isEdit && account.selectors) || {};
  writeValue('account-sel-email', selectors.email || '');
  writeValue('account-sel-next', selectors.next_button || '');
  writeValue('account-sel-password', selectors.password || '');
  writeValue('account-sel-submit', selectors.submit_button || '');
  writeValue('account-sel-2fa', selectors.two_factor || '');

  writeValue('account-captcha-strategy', isEdit ? account.captcha_strategy : 'auto');
  writeValue('account-captcha-type', isEdit ? account.captcha_type : '');
  writeValue('account-captcha-sitekey', isEdit ? account.captcha_sitekey : '');
  writeValue('account-success-keyword', isEdit ? account.success_url_keyword : '');
  writeValue('account-success-selector', isEdit ? account.success_selector : '');
  writeValue(
    'account-whitelist',
    isEdit ? (account.readonly_whitelist || []).join('\n') : defaults.whitelist.join('\n')
  );

  writeValue('account-proxy-mode', isEdit ? account.proxy_mode : 'direct');
  writeValue('account-proxy-url', isEdit ? account.proxy_url : '');
  writeValue('account-proxy-username', isEdit ? account.proxy_username : '');
  writeValue('account-proxy-password', '');

  const hasPassword = isEdit && !!account.has_password;
  const hasTotp = isEdit && !!account.has_totp_secret;
  const hasProxyPassword = isEdit && !!account.has_proxy_password;

  setPlaceholder('account-password', hasPassword ? '已配置密码，留空表示不修改' : '填写登录密码');
  setHint('account-password-hint', hasPassword ? '已保存登录密码，留空保持不变；勾选下方可清空。' : '');
  setHidden('account-clear-password-wrap', !hasPassword);
  writeChecked('account-clear-password', false);

  setPlaceholder('account-totp', hasTotp ? '已配置 TOTP 密钥，留空表示不修改' : 'base32 密钥，可留空');
  setHint('account-totp-hint', hasTotp ? '已保存 TOTP 密钥，留空保持不变。' : '');
  setHidden('account-clear-totp-wrap', !hasTotp);
  writeChecked('account-clear-totp', false);

  setPlaceholder('account-proxy-password', hasProxyPassword ? '已配置代理密码，留空表示不修改' : '');
  setHint('account-proxy-password-hint', hasProxyPassword ? '已保存代理密码，留空保持不变。' : '');
  setHidden('account-clear-proxy-wrap', !hasProxyPassword);
  writeChecked('account-clear-proxy', false);

  showFormError('account-form-error', '');
  openDialog('account-dialog');
}

function applySiteDefaults() {
  if (readValue('account-id')) {
    return;
  }
  const site = readValue('account-site');
  const defaults = SITE_DEFAULTS[site] || SITE_DEFAULTS.custom;
  writeValue('account-login-url', defaults.loginUrl);
  writeValue('account-login-mode', defaults.loginMode);
  writeValue('account-interval-days', defaults.intervalDays);
  writeValue('account-whitelist', defaults.whitelist.join('\n'));
}

function collectPayload() {
  const payload = {
    name: readValue('account-name'),
    site: readValue('account-site'),
    enabled: readChecked('account-enabled'),
    login_url: readValue('account-login-url'),
    login_mode: readValue('account-login-mode'),
    username: readValue('account-username'),
    browse_min_seconds: readNumber('account-browse-min', 30),
    browse_max_seconds: readNumber('account-browse-max', 600),
    interval_days: readNumber('account-interval-days', 30),
    interval_jitter_hours: readNumber('account-jitter', 6),
    selectors: {
      email: readValue('account-sel-email'),
      next_button: readValue('account-sel-next'),
      password: readValue('account-sel-password'),
      submit_button: readValue('account-sel-submit'),
      two_factor: readValue('account-sel-2fa')
    },
    captcha_strategy: readValue('account-captcha-strategy'),
    captcha_type: readValue('account-captcha-type'),
    captcha_sitekey: readValue('account-captcha-sitekey'),
    success_url_keyword: readValue('account-success-keyword'),
    success_selector: readValue('account-success-selector'),
    readonly_whitelist: readRawValue('account-whitelist')
      .split('\n')
      .map((item) => item.trim())
      .filter((item) => item !== ''),
    proxy_mode: readValue('account-proxy-mode'),
    proxy_url: readValue('account-proxy-url'),
    proxy_username: readValue('account-proxy-username'),
    notify_policy: readValue('account-notify-policy')
  };

  const password = readRawValue('account-password');
  if (password !== '') {
    payload.password = password;
  }
  if (readChecked('account-clear-password')) {
    payload.clear_password = true;
  }

  const totp = readRawValue('account-totp');
  if (totp !== '') {
    payload.totp_secret = totp;
  }
  if (readChecked('account-clear-totp')) {
    payload.clear_totp_secret = true;
  }

  const proxyPassword = readRawValue('account-proxy-password');
  if (proxyPassword !== '') {
    payload.proxy_password = proxyPassword;
  }
  if (readChecked('account-clear-proxy')) {
    payload.clear_proxy_password = true;
  }
  return payload;
}

async function handleAccountSubmit(event) {
  event.preventDefault();
  showFormError('account-form-error', '');

  const id = readValue('account-id');
  const payload = collectPayload();
  if (!payload.name) {
    showFormError('account-form-error', '请填写账号名称');
    return;
  }
  if (!payload.username) {
    showFormError('account-form-error', '请填写登录邮箱或用户名');
    return;
  }
  if (!payload.login_url) {
    showFormError('account-form-error', '请填写登录地址');
    return;
  }

  const button = document.getElementById('account-submit');
  await withBusy(button, '保存中…', async () => {
    try {
      if (id) {
        await api.updateAccount(id, payload);
      } else {
        await api.createAccount(payload);
      }
      closeDialog('account-dialog');
      toast('账号已保存', 'ok');
      await reload();
    } catch (error) {
      showFormError('account-form-error', errorMessage(error));
    }
  });
}

/* ------------------------------ 立即测试 ------------------------------ */

function setTaskStatus(status) {
  const node = document.getElementById('task-status');
  if (!node) {
    return;
  }
  node.className = 'pill pill-' + (status || 'queued');
  node.textContent = status === 'running' ? '执行中' : status === 'success' ? '成功' : status === 'failed' ? '失败' : '排队中';
}

function resetTaskDialog(account) {
  setTaskStatus('queued');
  setText('task-account', account.name || '');
  setText('task-stage', '排队中');
  setText('task-message', '已受理，正在等待串行队列调度…');
  const progress = document.getElementById('task-progress');
  if (progress) {
    progress.removeAttribute('value');
  }
  clear(document.getElementById('task-steps'));
  seenStages = [];
}

function rememberStage(task) {
  if (!task || !task.stage) {
    return;
  }
  const last = seenStages.length ? seenStages[seenStages.length - 1].stage : '';
  if (last === task.stage) {
    return;
  }
  seenStages.push({ stage: task.stage, message: task.message || '' });
  const list = document.getElementById('task-steps');
  if (!list) {
    return;
  }
  list.appendChild(
    el('li', null, [
      el('span', { class: 'step-stage', text: stageLabel(task.stage) }),
      el('span', { text: task.message || '' })
    ])
  );
}

function renderTask(task) {
  if (!task) {
    return;
  }
  setTaskStatus(task.status);
  setText('task-account', task.account_name || '');
  setText('task-stage', stageLabel(task.stage) || '排队中');
  setText('task-message', task.message || '');
  setText('task-status', task.status === 'running' ? '执行中' : task.status === 'success' ? '成功' : task.status === 'failed' ? '失败' : '排队中');

  const progress = document.getElementById('task-progress');
  if (progress) {
    if (task.status === 'success' || task.status === 'failed') {
      progress.value = 100;
      progress.max = 100;
    } else {
      progress.max = 100;
      progress.value = STAGE_PROGRESS[task.stage] || 50;
    }
  }
}

async function pollOnce() {
  if (!pollTaskId) {
    return;
  }
  try {
    const task = await api.task(pollTaskId);
    renderTask(task);
    rememberStage(task);
    if (task.status === 'success' || task.status === 'failed') {
      stopPolling();
      await reload();
    }
  } catch (error) {
    stopPolling();
    setText('task-message', errorMessage(error));
    setTaskStatus('failed');
  }
}

async function startTest(account) {
  stopPolling();
  resetTaskDialog(account);
  openDialog('task-dialog');

  let task;
  try {
    task = await api.testAccount(account.id);
  } catch (error) {
    setTaskStatus('failed');
    setText('task-stage', '无法启动');
    setText('task-message', errorMessage(error));
    return;
  }

  renderTask(task);
  rememberStage(task);
  pollTaskId = task.id;
  pollTimer = window.setInterval(() => {
    pollOnce().catch(() => undefined);
  }, 1200);
}

/* ------------------------------ 绑定 ------------------------------ */

function bindOnce() {
  if (bound) {
    return;
  }
  bound = true;

  const create = document.getElementById('account-create');
  if (create) {
    create.addEventListener('click', () => openAccountDialog(null));
  }
  const refresh = document.getElementById('accounts-refresh');
  if (refresh) {
    refresh.addEventListener('click', () => {
      reload().catch((error) => toast(errorMessage(error), 'error'));
    });
  }
  const form = document.getElementById('account-form');
  if (form) {
    form.addEventListener('submit', handleAccountSubmit);
  }
  const site = document.getElementById('account-site');
  if (site) {
    site.addEventListener('change', applySiteDefaults);
  }
  const taskDialog = document.getElementById('task-dialog');
  if (taskDialog) {
    taskDialog.addEventListener('close', stopPolling);
    taskDialog.addEventListener('cancel', stopPolling);
  }
}

export async function render() {
  bindOnce();
  stopPolling();
  await reload();
}

export function reset() {
  stopPolling();
  closeDialog('task-dialog');
}
