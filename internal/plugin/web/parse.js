"use strict";

function unescapeMarkdown(value) {
  return value.replace(/\\([*_\[\]\\])/g, "$1");
}

// Accept the same Base32 forms as 2fa.fun/otplib: any case, spaces, hyphens,
// and optional trailing padding. Returns the canonical unpadded uppercase form.
function normalizeTwoFA(raw) {
  const value = String(raw || "").replace(/[\s-]/g, "").toUpperCase();
  if (!/^[A-Z2-7]+={0,6}$/.test(value)) return "";
  const unpadded = value.replace(/=+$/, "");
  if (unpadded.length < 8 || unpadded.length > 128) return "";
  if ([1, 3, 6].includes(unpadded.length % 8)) return "";
  return unpadded;
}

function parseRows(text) {
  if (text.length > 1024 * 1024) throw Error("粘贴内容超过 1 MiB");
  const seen = new Set(), rows = [];
  for (const [index, raw] of text.split(/\r\n?|\n/).entries()) {
    if (!raw.trim()) continue;
    if (rows.length === 500) throw Error("每次最多解析 500 行");
    let line = raw.trim().replace(/^\[([^\]\n]+)\]\(mailto:[^)\n]*\)/i, "$1");
    const first = line.indexOf("----"), last = line.lastIndexOf("----");
    const email = first < 0 ? "" : line.slice(0, first).trim().toLowerCase();
    const validEmail = /^[^\s@<>[\]]+@[^\s@<>[\]]+\.[^\s@<>[\]]+$/.test(email) && email.length <= 254;
    const password = first >= 0 && last > first ? unescapeMarkdown(line.slice(first + 4, last)) : "";
    const twofa = last >= 0 ? normalizeTwoFA(line.slice(last + 4)) : "";
    let error = "";
    if (!validEmail || first === last) error = "请检查邮箱和分隔符";
    else if (password.length === 0 || password.length > 4096) error = "密码为空或过长";
    else if (!twofa) error = "2FA 格式无效";
    else if (seen.has(email)) error = "重复行";
    else seen.add(email);
    rows.push({line: index + 1, email: validEmail ? email : "", password: error ? "" : password, twofa: error ? "" : twofa, error});
  }
  return rows;
}

function matchedFiles(rows, accounts) {
  return rows.map(row => {
    const files = accounts.filter(a => (a.email || "").trim().toLowerCase() === row.email);
    const reason = row.error || (files.length > 1 ? "多个同名邮箱，未关联" : files.length ? "" : "未找到 OAuth 文件");
    return {...row, reason, file: reason ? null : files[0]};
  });
}

// Binding is only offered for known, unbound SIWC credentials. Re-login is
// only offered when CPA explicitly reports that automatic renewal needs it.
function accountActions(a) {
  return {
    bind: !!(a && a.known && !a.bound),
    relogin: !!(a && a.requires_sign_in === true),
  };
}

if (typeof module !== "undefined") module.exports = {parseRows, matchedFiles, normalizeTwoFA, accountActions};
