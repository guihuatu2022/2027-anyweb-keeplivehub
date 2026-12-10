// 统一的 API 客户端：所有请求都携带 Authorization: Bearer 令牌，
// 令牌仅保存在 sessionStorage（关闭标签页即失效），绝不使用 Cookie。

const TOKEN_KEY = 'anyweb.session.token';
const ADMIN_KEY = 'anyweb.session.admin';

let token = '';
let unauthorizedHandler = null;

try {
  token = window.sessionStorage.getItem(TOKEN_KEY) || '';
} catch (error) {
  token = '';
}

export class ApiError extends Error {
  constructor(status, code, message, payload) {
    super(message || '请求失败');
    this.name = 'ApiError';
    this.status = status;
    this.code = code || '';
    this.payload = payload || null;
  }
}

export function getToken() {
  return token;
}

export function setToken(value) {
  token = value || '';
  try {
    if (token) {
      window.sessionStorage.setItem(TOKEN_KEY, token);
    } else {
      window.sessionStorage.removeItem(TOKEN_KEY);
    }
  } catch (error) {
    /* 隐私模式下 sessionStorage 可能不可用，退化为内存态 */
  }
}

export function hasToken() {
  return token !== '';
}

export function clearToken() {
  setToken('');
  try {
    window.sessionStorage.removeItem(ADMIN_KEY);
  } catch (error) {
    /* ignore */
  }
}

export function rememberAdmin(name) {
  try {
    window.sessionStorage.setItem(ADMIN_KEY, name || '');
  } catch (error) {
    /* ignore */
  }
}

export function rememberedAdmin() {
  try {
    return window.sessionStorage.getItem(ADMIN_KEY) || '';
  } catch (error) {
    return '';
  }
}

export function onUnauthorized(handler) {
  unauthorizedHandler = handler;
}

async function request(method, path, body) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) {
    headers.Authorization = 'Bearer ' + token;
  }

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error'
    });
  } catch (error) {
    throw new ApiError(0, 'network_error', '无法连接服务器，请检查服务是否正在运行');
  }

  const contentType = response.headers.get('content-type') || '';
  let payload = null;
  if (contentType.indexOf('application/json') >= 0) {
    try {
      payload = await response.json();
    } catch (error) {
      payload = null;
    }
  }

  if (!response.ok) {
    const errorBody = (payload && payload.error) || {};
    const code = errorBody.code || 'http_' + response.status;
    const message = errorBody.message || '请求失败（HTTP ' + response.status + '）';
    if (response.status === 401 && unauthorizedHandler) {
      unauthorizedHandler(code);
    }
    throw new ApiError(response.status, code, message, errorBody);
  }

  return payload;
}

export const api = {
  health: () => request('GET', '/api/health'),

  authConfig: () => request('GET', '/api/auth/config'),
  login: (username, password, turnstileToken) =>
    request('POST', '/api/auth/login', {
      username,
      password,
      turnstile_token: turnstileToken || ''
    }),
  logout: () => request('POST', '/api/auth/logout'),
  session: () => request('GET', '/api/auth/session'),
  changePassword: (oldPassword, newPassword) =>
    request('POST', '/api/auth/password', {
      old_password: oldPassword,
      new_password: newPassword
    }),

  overview: () => request('GET', '/api/overview'),
  schedulerStatus: () => request('GET', '/api/scheduler/status'),

  settings: () => request('GET', '/api/settings'),
  updateSettings: (payload) => request('PUT', '/api/settings', payload),
  captchaBalance: () => request('GET', '/api/captcha/balance'),
  sendTestEmail: () => request('POST', '/api/notify/test'),

  accounts: () => request('GET', '/api/accounts'),
  account: (id) => request('GET', '/api/accounts/' + encodeURIComponent(id)),
  createAccount: (payload) => request('POST', '/api/accounts', payload),
  updateAccount: (id, payload) =>
    request('PUT', '/api/accounts/' + encodeURIComponent(id), payload),
  deleteAccount: (id) => request('DELETE', '/api/accounts/' + encodeURIComponent(id)),
  setAccountEnabled: (id, enabled) =>
    request('PATCH', '/api/accounts/' + encodeURIComponent(id) + '/enabled', { enabled }),
  testAccount: (id) =>
    request('POST', '/api/accounts/' + encodeURIComponent(id) + '/test'),
  task: (taskId) => request('GET', '/api/tasks/' + encodeURIComponent(taskId)),

  logs: (params) => request('GET', '/api/logs?' + buildQuery(params)),
  log: (id) => request('GET', '/api/logs/' + encodeURIComponent(id))
};

function buildQuery(params) {
  const search = new URLSearchParams();
  Object.keys(params || {}).forEach((key) => {
    const value = params[key];
    if (value === undefined || value === null || value === '') {
      return;
    }
    search.set(key, String(value));
  });
  return search.toString();
}

// 截图必须通过鉴权接口以 Bearer 令牌 fetch，再转为 Blob URL 渲染，
// 绝不暴露无鉴权的静态文件路径。
export async function fetchScreenshotBlobUrl(logId) {
  let response;
  try {
    response = await fetch('/api/logs/' + encodeURIComponent(logId) + '/screenshot', {
      headers: token ? { Authorization: 'Bearer ' + token } : {},
      cache: 'no-store',
      credentials: 'omit'
    });
  } catch (error) {
    throw new ApiError(0, 'network_error', '无法连接服务器');
  }

  if (!response.ok) {
    let message = '截图加载失败（HTTP ' + response.status + '）';
    try {
      const payload = await response.json();
      if (payload && payload.error && payload.error.message) {
        message = payload.error.message;
      }
    } catch (error) {
      /* 非 JSON 响应时使用默认文案 */
    }
    if (response.status === 401 && unauthorizedHandler) {
      unauthorizedHandler('unauthorized');
    }
    throw new ApiError(response.status, 'screenshot_failed', message);
  }

  const blob = await response.blob();
  return URL.createObjectURL(blob);
}
