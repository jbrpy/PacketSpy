/**
 * domain.js —— 域名关联匹配（主进程与渲染进程共用，UMD）
 *
 * “关联域名”采用实用规则：
 *  - 精确域名、其子域名；
 *  - 同一可注册主域（eTLD+1，兼容 com.cn / co.uk 等常见多级后缀）；
 *  - 请求的 Referer / Origin 来源属于该域名（页面主域发出的关联请求）。
 *
 * 过滤框也允许直接粘贴完整 URL，或输入非域名关键字（退化为包含匹配）。
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.DomainUtil = api;
})(typeof window !== 'undefined' ? window : globalThis, function () {
  'use strict';

  const MULTI_SUFFIX = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn',
    'com.hk', 'org.hk', 'com.tw', 'org.tw',
    'co.jp', 'ne.jp', 'or.jp', 'co.kr', 'com.au', 'com.br'
  ]);

  /** 从 URL / host:port / 域名中提取纯主机名（小写）。 */
  function hostOf(input) {
    if (!input) return '';
    let s = String(input).trim().toLowerCase();
    if (!s) return '';
    if (/^[a-z]+:\/\//.test(s)) {
      try { return new URL(s).hostname.replace(/^\[|\]$/g, ''); } catch { /* 落到手工解析 */ }
    }
    s = s.replace(/^[^@/]*@/, '');          // 去掉 user:pass@
    s = s.split('/')[0].split('?')[0];      // 去掉路径/查询
    s = s.replace(/:\d+$/, '');             // 去掉端口
    return s.replace(/^\[|\]$/g, '');
  }

  /** 取可注册主域（简化 eTLD+1）；IP 与单标签主机原样返回。 */
  function registrableDomain(input) {
    const h = hostOf(input);
    if (!h) return '';
    if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) return h;
    const parts = h.split('.').filter(Boolean);
    if (parts.length <= 2) return h;
    const last2 = parts.slice(-2).join('.');
    if (MULTI_SUFFIX.has(last2) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return last2;
  }

  /** 判断主机是否属于过滤词所描述的域名族（子域 / 同主域）。 */
  function hostRelated(host, query) {
    const h = hostOf(host);
    const q = String(query || '').trim().toLowerCase();
    if (!q) return true;
    if (!h) return false;

    const qh = hostOf(q);
    // 过滤词是域名或 URL（含点号的主机）时按域名族匹配。
    if (qh && qh.includes('.')) {
      if (h === qh || h.endsWith('.' + qh)) return true;
      return registrableDomain(h) === registrableDomain(qh);
    }
    // 否则按普通关键字在主机名中包含匹配。
    return h.includes(q.toLowerCase());
  }

  function refererHost(session) {
    if (!session) return '';
    if (session.referer) return hostOf(session.referer);
    const headers = session.reqHeaders || [];
    if (Array.isArray(headers)) {
      const hit = headers.find((x) => x && String(x.k).toLowerCase() === 'referer');
      if (hit) return hostOf(hit.v);
    }
    return '';
  }

  /**
   * 查看模式：会话是否与过滤词相关。
   * 匹配 URL / 主机 / 路径文本，或主机、Referer 的域名族。
   */
  function sessionMatches(session, query) {
    const q = String(query || '').trim();
    if (!q) return true;
    const ql = q.toLowerCase();

    if (session) {
      const textFields = [session.url, session.host, session.path, session.referer];
      if (textFields.some((f) => f && String(f).toLowerCase().includes(ql))) return true;
      if (hostRelated(session.host, q)) return true;
      const ref = refererHost(session);
      if (ref && hostRelated(ref, q)) return true;
    }
    return false;
  }

  /**
   * 断点模式：该会话是否应被拦截。
   * - 填写了过滤词：只拦截域名族 / Referer 关联的请求；
   * - 过滤词为空：断点开关开启时拦截全部 HTTP(S) 会话（全局断点）。
   * 调用方（proxy）已先判断 breakOnRequest/breakOnResponse 总开关，
   * 因此这里的“空过滤=全部”不会在用户未开启断点时误挂起流量。
   */
  function shouldBreak(session, filter) {
    const q = String(filter || '').trim();
    if (!q) return true;
    return sessionMatches(session, q);
  }

  return { hostOf, registrableDomain, hostRelated, refererHost, sessionMatches, shouldBreak };
});
