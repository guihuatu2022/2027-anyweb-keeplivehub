// 应用入口：登录态引导、哈希路由、顶部栏与抽屉导航。

import {
  api,
  clearToken,
  hasToken,
  onUnauthorized,
  rememberAdmin
} from './api.js';
import { bindDialogCloseButtons, errorMessage, setTurnstileAllowed, toast } from './ui.js';
import * as loginView from './views/login.js';
import * as overviewView from './views/overview.js';
import * as accountsView from './views/accounts.js';
import * as logsView from './views/logs.js';
import * as settingsView from './views/settings.js';

const RENDERERS = {
  overview: overviewView,
  accounts: accountsView,
  logs: logsView,
  settings: settingsView
};

export const state = {
  config: null,
  session: null,
  version: 'dev'
};

function parseHash() {
  let raw = window.location.hash || '';
  if (raw.charAt(0) === '#') {
    raw = raw.slice(1);
  }
  while (raw.charAt(0) === '/') {
    raw = raw.slice(1);
  }
  const parts = raw.split('/');
  const view = parts[0] || 'overview';
  const param = parts.length > 1 ? parts[1] : '';
  return { view: view, param: param };
}

function setActiveNav(view) {
  document.querySelectorAll('[data-nav]').forEach((node) => {
    const active = node.getAttribute('data-nav') === view;
    node.classList.toggle('active', active);
  });
}

function showApp() {
  const login = document.getElementById('view-login');
  const app = document.getElementById('app');
  if (login) {
    login.hidden = true;
  }
  if (app) {
    app.hidden = false;
  }
}

function hideApp() {
  const login = document.getElementById('view-login');
  const app = document.getElementById('app');
  if (app) {
    app.hidden = true;
  }
  if (login) {
    login.hidden = false;
  }
}

function showLogin(notice) {
  hideApp();
  loginView.init({
    config: state.config,
    notice: notice || '',
    onSuccess: enterApp
  });
}

async function enterApp(session) {
  state.session = session;
  const username = session && session.admin ? session.admin.username : '';
  rememberAdmin(username);
  const userNode = document.getElementById('topbar-user');
  if (userNode) {
    userNode.textContent = username || '—';
  }
  showApp();
  await renderRoute();
}

async function renderRoute() {
  const { view, param } = parseHash();
  const target = RENDERERS[view] ? view : 'overview';

  document.querySelectorAll('.view').forEach((node) => {
    node.hidden = node.id !== 'view-' + target;
  });
  setActiveNav(target);

  try {
    await RENDERERS[target].render({ param: param, state: state });
  } catch (error) {
    toast(errorMessage(error), 'error');
  }
  window.scrollTo(0, 0);
}

function closeDrawer() {
  document.body.classList.remove('nav-open');
  const toggle = document.getElementById('nav-toggle');
  if (toggle) {
    toggle.setAttribute('aria-expanded', 'false');
  }
}

function bindShell() {
  onUnauthorized(() => {
    clearToken();
    state.session = null;
    showLogin('登录已过期，请重新登录');
  });

  const logout = document.getElementById('logout-btn');
  if (logout) {
    logout.addEventListener('click', async () => {
      try {
        await api.logout();
      } catch (error) {
        /* 网络异常也照常清除本地令牌 */
      }
      clearToken();
      state.session = null;
      showLogin('已安全退出登录');
    });
  }

  const toggle = document.getElementById('nav-toggle');
  const sidebar = document.getElementById('sidebar');
  if (toggle) {
    toggle.addEventListener('click', () => {
      const open = document.body.classList.toggle('nav-open');
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }
  if (sidebar) {
    sidebar.addEventListener('click', (event) => {
      const link = event.target.closest('a[data-nav]');
      if (link) {
        closeDrawer();
      }
    });
  }
  document.addEventListener('click', (event) => {
    if (!document.body.classList.contains('nav-open')) {
      return;
    }
    const insideSidebar = sidebar && sidebar.contains(event.target);
    const isToggle = toggle && (event.target === toggle || toggle.contains(event.target));
    if (!insideSidebar && !isToggle) {
      closeDrawer();
    }
  });

  document.addEventListener('anyweb:logout', () => {
    clearToken();
    state.session = null;
    showLogin('密码已修改，请使用新密码重新登录');
  });

  window.addEventListener('hashchange', () => {
    if (state.session) {
      renderRoute();
    }
  });

  bindDialogCloseButtons(document);
  document.querySelectorAll('dialog').forEach((dialog) => {
    dialog.addEventListener('cancel', (event) => {
      event.preventDefault();
      dialog.close();
    });
  });
}

async function boot() {
  bindShell();

  try {
    state.config = await api.authConfig();
  } catch (error) {
    state.config = null;
  }
  const turnstile = state.config && state.config.turnstile ? state.config.turnstile : null;
  setTurnstileAllowed(!!(turnstile && turnstile.turnstile_enabled));

  try {
    const health = await api.health();
    if (health && health.version) {
      state.version = health.version;
    }
  } catch (error) {
    /* 健康检查失败不影响登录 */
  }
  const versionNode = document.getElementById('sidebar-version');
  if (versionNode) {
    versionNode.textContent = '版本 ' + state.version;
  }

  if (hasToken()) {
    try {
      const session = await api.session();
      await enterApp(session);
      return;
    } catch (error) {
      clearToken();
    }
  }

  showLogin('');
}

boot();
