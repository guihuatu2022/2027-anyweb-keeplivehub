// 总览面板：4 张状态卡 + 即将执行倒计时 + 最近 5 条执行简报。

import { api } from '../api.js';
import {
  clear,
  el,
  errorMessage,
  formatBeijing,
  formatDuration,
  setText,
  stageLabel,
  statusPill,
  toast
} from '../ui.js';

let bound = false;
let countdownTimer = null;

function pad(value) {
  return value < 10 ? '0' + value : String(value);
}

function stopCountdown() {
  if (countdownTimer) {
    window.clearInterval(countdownTimer);
    countdownTimer = null;
  }
}

function startCountdown(targetUnix) {
  const node = document.getElementById('next-run-countdown');
  if (!node) {
    return;
  }
  const tick = () => {
    const diff = targetUnix - Math.floor(Date.now() / 1000);
    if (diff <= 0) {
      node.textContent = '已到期，等待调度执行';
      return;
    }
    const days = Math.floor(diff / 86400);
    const hours = Math.floor((diff % 86400) / 3600);
    const minutes = Math.floor((diff % 3600) / 60);
    const seconds = diff % 60;
    const prefix = days > 0 ? days + ' 天 ' : '';
    node.textContent = prefix + pad(hours) + ':' + pad(minutes) + ':' + pad(seconds);
  };
  tick();
  countdownTimer = window.setInterval(tick, 1000);
}

function paintStats(data) {
  const stats = data.stats_30d || { total: 0, success: 0, failed: 0 };
  setText('stat-enabled', String(data.enabled_accounts || 0));
  setText('stat-total', '共 ' + (data.total_accounts || 0) + ' 个账号');

  if (Number(stats.total) > 0) {
    setText('stat-rate', Number(data.success_rate_30d || 0).toFixed(1) + '%');
    setText('stat-rate-detail', '成功 ' + stats.success + ' / 总计 ' + stats.total);
  } else {
    setText('stat-rate', '—');
    setText('stat-rate-detail', '近 30 天暂无执行记录');
  }

  const scheduler = data.scheduler || {};
  if (scheduler.running && scheduler.current_task) {
    const task = scheduler.current_task;
    setText('stat-queue', '运行中');
    setText('stat-queue-detail', (task.account_name || '未知账号') + ' · ' + stageLabel(task.stage));
  } else {
    setText('stat-queue', '空闲');
    setText('stat-queue-detail', '排队 ' + (scheduler.queued || 0) + ' 个 · 最大并发 ' + (scheduler.max_concurrency || 1));
  }

  const captcha = data.captcha || null;
  if (!captcha) {
    setText('stat-balance', '—');
    setText('stat-balance-detail', '打码服务未就绪');
    return;
  }
  if (!captcha.configured) {
    setText('stat-balance', '未配置');
    setText('stat-balance-detail', '可在「全局设置 → 打码平台」填写 API Key');
    return;
  }
  if (captcha.error) {
    setText('stat-balance', '查询失败');
    setText('stat-balance-detail', captcha.error);
    return;
  }
  const currency = captcha.currency || 'USD';
  const threshold = Number(captcha.low_balance_threshold || 0).toFixed(2);
  setText('stat-balance', Number(captcha.balance || 0).toFixed(2) + ' ' + currency);
  setText(
    'stat-balance-detail',
    captcha.low_balance ? '低于告警阈值 ' + threshold + ' ' + currency + '，请及时充值' : '告警阈值 ' + threshold + ' ' + currency
  );
}

function paintNextRun(data) {
  const scheduler = data.scheduler || {};
  const target = Number(scheduler.next_run_at || 0);
  const tag = document.getElementById('next-run-tag');
  const list = document.getElementById('next-run-list');
  clear(list);

  const upcoming = Array.isArray(data.upcoming) ? data.upcoming : [];
  upcoming.slice(0, 5).forEach((account) => {
    list.appendChild(
      el('li', null, [
        el('span', { text: account.name || '未命名账号' }),
        el('span', { class: 'hint', text: account.next_run_at_text || '未排期' })
      ])
    );
  });
  if (!upcoming.length) {
    list.appendChild(el('li', null, [el('span', { class: 'hint', text: '暂无已启用的账号' })]));
  }

  if (target > 0) {
    if (tag) {
      tag.textContent = '即将执行';
      tag.className = 'pill pill-running';
    }
    setText('next-run-detail', '预计执行时间：' + formatBeijing(target));
    startCountdown(target);
    return;
  }
  stopCountdown();
  if (tag) {
    tag.textContent = '暂无排期';
    tag.className = 'pill pill-queued';
  }
  setText('next-run-countdown', '暂无排期');
  setText('next-run-detail', '所有账号均有任务在队列中，或尚未添加账号');
}

function paintRecentLogs(data) {
  const list = document.getElementById('recent-logs');
  clear(list);
  const logs = Array.isArray(data.recent_logs) ? data.recent_logs : [];
  if (!logs.length) {
    list.appendChild(el('li', null, [el('span', { class: 'hint', text: '暂无执行记录' })]));
    return;
  }
  logs.forEach((entry) => {
    const title = entry.account_name || '未知账号';
    const subtitle =
      entry.status === 'success'
        ? '浏览 ' + formatDuration(entry.browse_seconds)
        : entry.error_message || '执行失败';
    list.appendChild(
      el('li', null, [
        statusPill(entry.status),
        el('div', { class: 'record-main' }, [
          el('span', { class: 'record-title', text: title }),
          el('span', { class: 'record-sub', text: subtitle })
        ]),
        el('span', {
          class: 'record-time',
          text: entry.started_at_text || formatBeijing(entry.started_at)
        })
      ])
    );
  });
}

function bindOnce() {
  if (bound) {
    return;
  }
  bound = true;
  const refresh = document.getElementById('overview-refresh');
  if (refresh) {
    refresh.addEventListener('click', () => {
      render().catch((error) => toast(errorMessage(error), 'error'));
    });
  }
}

export async function render() {
  bindOnce();
  stopCountdown();
  const data = await api.overview();
  paintStats(data);
  paintNextRun(data);
  paintRecentLogs(data);
}

export function reset() {
  stopCountdown();
}
