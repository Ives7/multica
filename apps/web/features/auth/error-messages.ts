// Error code → user-facing copy. Server-side OAuth failures redirect
// to /auth/error?code=<CODE>; the table lives client-side because the
// page renders the message and translations come from the same locale
// bundle as the rest of the SPA.
//
// Adding a code here? Make sure the matching key exists in
// packages/views/locales/{en,zh-Hans}/auth.json — the i18n key
// consistency test (Phase 7) will fail the build otherwise.

const MESSAGES: Record<string, string> = {
  INVALID_STATE: "登录会话已失效,请重新登录",
  TENANT_NOT_ALLOWED: "当前飞书租户未授权访问本系统,请联系管理员",
  LARK_TOKEN_EXCHANGE_FAILED: "飞书登录失败,请稍后重试",
  LARK_UPSTREAM_TIMEOUT: "飞书服务暂时不可达,请稍后重试",
  SESSION_PERSIST_FAILED: "会话存储不可用,请稍后重试",
  LOGIN_LOOP: "检测到登录循环,请清除浏览器 cookie 后重试",
  UNKNOWN: "未知错误,请稍后重试",
};

export function errorMessage(code: string): string {
  return MESSAGES[code] ?? MESSAGES.UNKNOWN;
}
