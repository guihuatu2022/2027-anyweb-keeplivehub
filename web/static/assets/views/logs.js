// 执行日志：分页、账号筛选、仅看失败、步骤轨迹详情与鉴权截图弹窗。

import { api, fetchScreenshotBlobUrl } from '../api.js';
import {
  captchaLabel,
  clear,
  el,
  errorMessage,
  formatBeijing,
  formatDuration,
  openDialog,
  setHidden,
  setText,
  showFormError,
  statusPill,
  toast,
  triggerLabel
} from '../ui.js';

let bound = false;
let page = 1;
let pageSize = 20;
let total = 0;
let accountId = '';
let onlyFailed = false;
let screenshotUrl = '';

function pageCount() {
  return Math.max(1, Math.ceil(total / pageSize));
}

function paintRows(items) {
  const body = document.getElementById('logs-body');
  clear(body);
  setHidden('logs-empty', items.length !== 0);

  items.forEach((entry) => {
    const summary =
      entry.status === 'success'
        ? '保活成功 · 浏览 ' + formatDuration(entry.browse_seconds)
        : (entry.error_stage ? '[' + entry.error_stage + '] ' : '') + (entry.error_message || '执行失败');
    const captcha =
      entry.captcha_type
        ? captchaLabel(entry.captcha_type) + (entry.captcha_duration_ms ? ' · ' + (entry.captcha_duration_ms / 1000).toFixed(1) + 's' : '')
        : '无';

    const detailButton = el('button', { class: 'btn-link', type: 'button', text: '详情' });
    detailButton.addEventListener('click', () => {
      showDetail(entry.id).catch((error) => toast(errorMessage(error), 'error'));
    });

    const actions = el('div', { class: 'cell-actions' }, [detailButton]);
    if (entry.has_screenshot) {
      const shotButton = el('button', { class: 'btn-link', type: 'button', text: '截图' });
      shotButton.addEventListener('click', () => {
        showScreenshot(entry.id).catch((error) => toast(errorMessage(error), 'error'));
      });
      actions.appendChild(shotButton);
    }

    body.appendChild(
      el('tr', null, [
        el('td', null, [el('span', { text: entry.started_at_text || '—' })]),
        el('td', null, [
          el('div', { class: 'cell-title', text: entry.account_name || '未知账号' }),
          el('div', { class: 'cell-sub', text: triggerLabel(entry.trigger) })
        ]),
        el('td', null, [statusPill(entry.status)]),
        el('td', null, [el('span', { text: formatDuration(entry.browse_seconds) })]),
        el('td', null, [el('span', { text: captcha })]),
        el('td', null, [el('span', { text: summary })]),
        el('td', null, [actions])
      ])
    );
  });
}

function paintPager() {
  const pages = pageCount();
  setText('logs-pageinfo', '第 ' + page + ' / ' + pages + ' 页 · 共 ' + total + ' 条');
  const prev = document.getElementById('logs-prev');
  const next = document.getElementById('logs-next');
  if (prev) {
    prev.disabled = page <= 1;
  }
  if (next) {
    next.disabled = page >= pages;
  }
}

async function load() {
  const payload = await api.logs({
    page: page,
    page_size: pageSize,
    account_id: accountId,
    only_failed: onlyFailed ? 1 : ''
  });
  const items = Array.isArray(payload.items) ? payload.items : [];
  total = Number(payload.total || 0);
  paintRows(items);
  paintPager();
}

async function loadAccountsIntoFilter() {
  const select = document.getElementById('logs-account');
  if (!select) {
    return;
  }
  try {
    const payload = await api.accounts();
    const items = Array.isArray(payload.items) ? payload.items : [];
    const current = accountId || select.value || '';
    clear(select);
    select.appendChild(el('option', { value: '', text: '全部账号' }));
    items.forEach((account) => {
      select.appendChild(el('option', { value: String(account.id), text: account.name || '未命名账号' }));
    });
    const matched = items.some((account) => String(account.id) === String(current));
    select.value = matched ? String(current) : '';
    accountId = select.value;
  } catch (error) {
    /* 筛选下拉加载失败不影响日志列表 */
  }
}

function addMeta(container, key, value) {
  container.appendChild(
    el('div', { class: 'detail-item' }, [
      el('span', { class: 'detail-key', text: key }),
      el('span', { class: 'detail-value', text: value === '' || value === null || value === undefined ? '—' : String(value) })
    ])
  );
}

async function showDetail(logId) {
  const entry = await api.log(logId);
  setText('log-detail-title', '执行详情 · ' + (entry.account_name || '未知账号'));

  const meta = document.getElementById('log-detail-meta');
  clear(meta);
  addMeta(meta, '开始时间', entry.started_at_text);
  addMeta(meta, '结束时间', entry.finished_at_text);
  addMeta(meta, '总耗时', formatDuration(entry.duration_seconds));
  addMeta(meta, '只读浏览', formatDuration(entry.browse_seconds));
  addMeta(meta, '触发方式', triggerLabel(entry.trigger));
  addMeta(meta, '人机验证', entry.captcha_type ? captchaLabel(entry.captcha_type) : '无');
  addMeta(meta, '打码耗时', entry.captcha_duration_ms ? (entry.captcha_duration_ms / 1000).toFixed(1) + ' 秒' : '—');
  addMeta(meta, '失败阶段', entry.error_stage || '—');
  addMeta(meta, '失败原因', entry.error_message || '—');

  const steps = document.getElementById('log-detail-steps');
  clear(steps);
  const stepList = Array.isArray(entry.steps) ? entry.steps : [];
  if (!stepList.length) {
    steps.appendChild(el('li', null, [el('span', { class: 'hint', text: '暂无步骤轨迹' })]));
  }
  stepList.forEach((step) => {
    const item = el('li', null, [
      el('span', { class: 'step-time', text: formatBeijing(step.at) }),
      el('span', { class: 'step-stage', text: step.stage || '' }),
      el('span', { text: step.message || '' })
    ]);
    if (entry.status === 'failed' && entry.error_stage === step.stage) {
      item.className = 'step-danger';
    }
    steps.appendChild(item);
  });

  const pages = document.getElementById('log-detail-pages');
  clear(pages);
  const visited = Array.isArray(entry.visited_pages) ? entry.visited_pages : [];
  if (!visited.length) {
    pages.appendChild(el('li', { text: '本次没有访问额外的只读页面' }));
  }
  visited.forEach((pageUrl) => {
    pages.appendChild(el('li', { text: pageUrl }));
  });

  setHidden('log-detail', false);
  const panel = document.getElementById('log-detail');
  if (panel && typeof panel.scrollIntoView === 'function') {
    panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}

async function showScreenshot(logId) {
  openDialog('screenshot-dialog');
  const image = document.getElementById('screenshot-image');
  if (image) {
    image.hidden = true;
    image.removeAttribute('src');
  }
  setHidden('screenshot-loading', false);
  setText('screenshot-loading', '正在通过鉴权接口加载截图…');
  showFormError('screenshot-error', '');

  if (screenshotUrl) {
    URL.revokeObjectURL(screenshotUrl);
    screenshotUrl = '';
  }

  try {
    screenshotUrl = await fetchScreenshotBlobUrl(logId);
    if (image) {
      image.src = screenshotUrl;
      image.hidden = false;
    }
    setHidden('screenshot-loading', true);
  } catch (error) {
    setHidden('screenshot-loading', true);
    showFormError('screenshot-error', errorMessage(error));
  }
}

function releaseScreenshot() {
  if (screenshotUrl) {
    URL.revokeObjectURL(screenshotUrl);
    screenshotUrl = '';
  }
}

function bindOnce() {
  if (bound) {
    return;
  }
  bound = true;

  const apply = document.getElementById('logs-apply');
  if (apply) {
    apply.addEventListener('click', () => {
      accountId = readAccountFilter();
      onlyFailed = !!(document.getElementById('logs-only-failed') || {}).checked;
      page = 1;
      load().catch((error) => toast(errorMessage(error), 'error'));
    });
  }

  const accountSelect = document.getElementById('logs-account');
  if (accountSelect) {
    accountSelect.addEventListener('change', () => {
      accountId = readAccountFilter();
      page = 1;
      load().catch((error) => toast(errorMessage(error), 'error'));
    });
  }

  const onlyFailedBox = document.getElementById('logs-only-failed');
  if (onlyFailedBox) {
    onlyFailedBox.addEventListener('change', () => {
      onlyFailed = !!onlyFailedBox.checked;
      page = 1;
      load().catch((error) => toast(errorMessage(error), 'error'));
    });
  }

  const refresh = document.getElementById('logs-refresh');
  if (refresh) {
    refresh.addEventListener('click', () => {
      load().catch((error) => toast(errorMessage(error), 'error'));
    });
  }

  const prev = document.getElementById('logs-prev');
  if (prev) {
    prev.addEventListener('click', () => {
      if (page > 1) {
        page -= 1;
        load().catch((error) => toast(errorMessage(error), 'error'));
      }
    });
  }
  const next = document.getElementById('logs-next');
  if (next) {
    next.addEventListener('click', () => {
      if (page < pageCount()) {
        page += 1;
        load().catch((error) => toast(errorMessage(error), 'error'));
      }
    });
  }

  const closeDetail = document.getElementById('log-detail-close');
  if (closeDetail) {
    closeDetail.addEventListener('click', () => setHidden('log-detail', true));
  }

  const screenshotDialog = document.getElementById('screenshot-dialog');
  if (screenshotDialog) {
    screenshotDialog.addEventListener('close', releaseScreenshot);
    screenshotDialog.addEventListener('cancel', releaseScreenshot);
  }
}

function readAccountFilter() {
  const select = document.getElementById('logs-account');
  return select ? String(select.value || '') : '';
}

export async function render(context) {
  bindOnce();
  if (context && context.param) {
    accountId = String(context.param);
  }
  await loadAccountsIntoFilter();
  await load();
}

export function reset() {
  releaseScreenshot();
}
