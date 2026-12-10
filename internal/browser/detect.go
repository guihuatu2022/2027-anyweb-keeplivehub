package browser

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Detection 是目标站人机验证嗅探结果。
type Detection struct {
	// Type 是识别出的验证码类型（recaptcha_v2 / recaptcha_v3 / turnstile / hcaptcha）。
	Type string `json:"type"`
	// SiteKey 是提取到的站点密钥（可能为空）。
	SiteKey string `json:"sitekey"`
	// PageURL 是扫描时的页面地址。
	PageURL string `json:"pageUrl"`
	// FrameCount 是页面内 iframe 数量，便于排错。
	FrameCount int `json:"frames"`
}

// Detected 报告是否识别到验证码。
func (d Detection) Detected() bool {
	return strings.TrimSpace(d.Type) != ""
}

// ParseDetection 解析嗅探脚本返回的 JSON。
func ParseDetection(raw string) (Detection, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return Detection{}, nil
	}
	var detection Detection
	if err := json.Unmarshal([]byte(trimmed), &detection); err != nil {
		return Detection{}, fmt.Errorf("browser: 解析验证码嗅探结果失败: %w", err)
	}
	detection.Type = strings.ToLower(strings.TrimSpace(detection.Type))
	detection.SiteKey = strings.TrimSpace(detection.SiteKey)
	detection.PageURL = strings.TrimSpace(detection.PageURL)
	return detection, nil
}

// DetectionScript 扫描页面特征并识别验证码类型、提取 sitekey。
// 返回 JSON 字符串，由 ParseDetection 解析。
const DetectionScript = `() => {
  const result = { type: '', sitekey: '', pageUrl: location.href, frames: 0 };
  const iframes = document.querySelectorAll('iframe');
  result.frames = iframes.length;

  const turnstile = document.querySelector('.cf-turnstile[data-sitekey]');
  if (turnstile) {
    result.type = 'turnstile';
    result.sitekey = turnstile.getAttribute('data-sitekey') || '';
    return JSON.stringify(result);
  }

  const hcaptcha = document.querySelector('.h-captcha[data-sitekey]');
  if (hcaptcha) {
    result.type = 'hcaptcha';
    result.sitekey = hcaptcha.getAttribute('data-sitekey') || '';
    return JSON.stringify(result);
  }

  const recaptcha = document.querySelector('.g-recaptcha[data-sitekey]');
  if (recaptcha) {
    result.type = 'recaptcha_v2';
    result.sitekey = recaptcha.getAttribute('data-sitekey') || '';
    return JSON.stringify(result);
  }

  for (const frame of iframes) {
    const src = frame.getAttribute('src') || '';
    if (src.indexOf('recaptcha') >= 0) {
      const match = src.match(/[?&]k=([^&]+)/);
      result.type = 'recaptcha_v2';
      result.sitekey = match ? decodeURIComponent(match[1]) : '';
      return JSON.stringify(result);
    }
    if (src.indexOf('challenges.cloudflare.com') >= 0) {
      result.type = 'turnstile';
      return JSON.stringify(result);
    }
    if (src.indexOf('hcaptcha.com') >= 0) {
      result.type = 'hcaptcha';
      return JSON.stringify(result);
    }
  }

  const scripts = document.querySelectorAll('script[src]');
  for (const script of scripts) {
    const src = script.getAttribute('src') || '';
    if (src.indexOf('recaptcha') < 0) {
      continue;
    }
    const render = src.match(/[?&]render=([^&]+)/);
    if (render && render[1] !== 'explicit') {
      result.type = 'recaptcha_v3';
      result.sitekey = decodeURIComponent(render[1]);
      return JSON.stringify(result);
    }
    const key = src.match(/[?&]key=([^&]+)/);
    if (key) {
      result.type = 'recaptcha_v3';
      result.sitekey = decodeURIComponent(key[1]);
      return JSON.stringify(result);
    }
  }

  return JSON.stringify(result);
}`

// TokenInjectionScript 把验证码令牌写入页面，并主动触发页面绑定的回调函数，
// 用于解锁默认禁用的登录按钮（兼容 data-callback 与 ___grecaptcha_cfg.clients）。
// 返回成功触发的回调数量。
const TokenInjectionScript = `(token) => {
  let called = 0;

  const fields = document.querySelectorAll('textarea[name="g-recaptcha-response"], #g-recaptcha-response, textarea[name="h-captcha-response"], input[name="cf-turnstile-response"]');
  for (const field of fields) {
    field.value = token;
    /* 只写文本节点，绝不使用 innerHTML，避免把外部令牌当作 HTML 解析。 */
    field.textContent = token;
    field.style.display = 'block';
    field.dispatchEvent(new Event('input', { bubbles: true }));
    field.dispatchEvent(new Event('change', { bubbles: true }));
  }

  const callWith = (fn) => {
    try {
      fn(token);
      called += 1;
    } catch (error) {
      /* 页面回调异常不影响后续注入 */
    }
  };

  const resolvePath = (path) => {
    let current = window;
    for (const part of String(path).split('.')) {
      if (!current) {
        return null;
      }
      current = current[part];
    }
    return typeof current === 'function' ? current : null;
  };

  const callbackNodes = document.querySelectorAll('[data-callback]');
  for (const node of callbackNodes) {
    const fn = resolvePath(node.getAttribute('data-callback'));
    if (fn) {
      callWith(fn);
    }
  }

  const seen = new Set();
  const walk = (node, depth) => {
    if (!node || depth > 8 || typeof node !== 'object' || seen.has(node)) {
      return;
    }
    seen.add(node);
    let keys = [];
    try {
      keys = Object.keys(node);
    } catch (error) {
      return;
    }
    for (const key of keys) {
      let value = null;
      try {
        value = node[key];
      } catch (error) {
        continue;
      }
      if (typeof value === 'function') {
        if (key === 'callback' || key === 'bind' || key === 'promiseCallback') {
          callWith(value);
        }
      } else if (value && typeof value === 'object') {
        walk(value, depth + 1);
      }
    }
  };

  try {
    const config = window.___grecaptcha_cfg;
    if (config && config.clients) {
      walk(config.clients, 0);
    }
  } catch (error) {
    /* 页面未加载 reCAPTCHA 时忽略 */
  }

  return called;
}`
