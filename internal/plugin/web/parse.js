"use strict";

const EMAIL_PATTERN = /[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+/gi;
const URL_PATTERN = /^(?:(?:https?|socks5h?|ftp)\\?:\/\/|www\.)/i;

function unescapeMarkdown(value) {
  return String(value ?? "").replace(/\\([*_\[\]\\])/g, "$1");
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

function cleanField(raw) {
  let value = String(raw ?? "").trim();
  value = value.replace(/^\\+|\\+$/g, "").trim();
  return value.replace(/^["'`]+|["'`]+$/g, "").trim();
}

function extractTwoFA(raw) {
  let value = cleanField(raw);
  if (!value || URL_PATTERN.test(value)) return "";
  let direct = normalizeTwoFA(value);
  if (direct) return direct;
  value = value.replace(/^(?:2FA|TOTP|OTP)\s*[:：=]\s*/i, "");
  direct = normalizeTwoFA(value);
  if (direct) return direct;
  const tokens = value.match(/[A-Za-z2-7][A-Za-z2-7 \t-]{7,143}={0,6}/g) || [];
  for (const token of tokens) {
    const normalized = normalizeTwoFA(token);
    if (normalized) return normalized;
  }
  return "";
}

function unwrapMailtoLinks(line) {
  return line.replace(/\[([^\]\r\n]+)\]\(mailto:[^)\r\n]*\)/gi, "$1");
}

function accountStarts(line) {
  const starts = [];
  EMAIL_PATTERN.lastIndex = 0;
  let match;
  while ((match = EMAIL_PATTERN.exec(line))) {
    const separator = match[0].indexOf("----");
    const emailLength = separator > 0 ? separator : match[0].length;
    const after = line.slice(match.index + emailLength, match.index + emailLength + 16);
    if (/^\s*----/.test(after)) starts.push(match.index);
  }
  return starts;
}

function parseCandidate(candidate, lineNumber) {
  const parts = candidate.split("----");
  const email = cleanField(parts[0]).replace(/^\\+/, "").toLowerCase();
  const validEmail = /^[^\s@<>[\]]+@[^\s@<>[\]]+\.[^\s@<>[\]]+$/.test(email) && email.length <= 254;

  let totpIndex = -1;
  let twofa = "";
  for (let index = parts.length - 1; index >= 2; index--) {
    const field = cleanField(parts[index]);
    if (URL_PATTERN.test(field)) continue;
    const found = extractTwoFA(field);
    if (found) {
      totpIndex = index;
      twofa = found;
      break;
    }
  }

  const passwordParts = totpIndex >= 2 ? parts.slice(1, totpIndex) : [];
  const password = passwordParts.join("----");
  let error = "";
  if (!validEmail) error = "请检查邮箱和分隔符";
  else if (totpIndex < 2) error = "2FA 格式无效";
  else if (!password || passwordParts[0] === "" || passwordParts.at(-1) === "" || password.length > 4096) error = "密码为空或过长";
  else if (!twofa) error = "2FA 格式无效";

  return {
    line: lineNumber,
    email: validEmail ? email : "",
    password: error ? "" : unescapeMarkdown(password),
    twofa: error ? "" : twofa,
    error,
  };
}

// Tolerates arbitrary wrapping text, Markdown-escaped links, trailing verification URLs,
// decorative backslashes, and multiple records on one line. Only credential-like
// records are returned; unrelated lines are discarded instead of becoming errors.
function parseRows(text) {
  text = String(text ?? "");
  if (text.length > 1024 * 1024) throw Error("粘贴内容超过 1 MiB");
  const seen = new Set();
  const rows = [];
  const lines = text.replace(/\r\n?/g, "\n").split("\n");

  for (const [lineIndex, rawLine] of lines.entries()) {
    const line = unwrapMailtoLinks(rawLine);
    const starts = accountStarts(line);
    for (let index = 0; index < starts.length; index++) {
      if (rows.length === 500) throw Error("每次最多解析 500 条账号记录");
      const candidate = line.slice(starts[index], starts[index + 1] ?? line.length).trim();
      const row = parseCandidate(candidate, lineIndex + 1);
      if (!row.error) {
        if (seen.has(row.email)) {
          row.error = "重复行";
          row.password = "";
          row.twofa = "";
        } else {
          seen.add(row.email);
        }
      }
      rows.push(row);
    }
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

function accountNeedsAttention(account) {
  return !!account && (
    account.requires_sign_in === true ||
    account.known === false ||
    (account.use_siwc === true && account.bound === false)
  );
}

function wildcardMatch(haystack, query) {
  const pattern = String(query || "").trim().toLowerCase();
  if (!pattern) return true;
  if (!pattern.includes("*")) return haystack.includes(pattern);
  const source = pattern.split("*").map(part => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*");
  return new RegExp(source, "i").test(haystack);
}

function filterAccounts(accounts, query = "", status = "all") {
  const needle = String(query || "").trim().toLowerCase();
  return (accounts || []).filter(account => {
    if (status === "active" && account.disabled) return false;
    if (status === "inactive" && !account.disabled) return false;
    if (status === "problem" && !accountNeedsAttention(account)) return false;
    const haystack = [account.email, account.name, account.id, account.note, account.provider]
      .filter(Boolean).join(" ").toLowerCase();
    return wildcardMatch(haystack, needle);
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

function verdictLabel(verdict) {
  if (verdict === "normal") return "正常";
  if (verdict === "risk") return "风险";
  return "未判定";
}

function testModeLabel(mode) {
  return mode === "siwc" ? "SIWC 测试" : "指纹测试";
}

// A selected test replaces the previous report, so its start timestamp lets
// the page recover the exact per-account findings after a reload as well as
// during live polling. Older inspection history is deliberately excluded.
function summarizeTestReport(accounts, state) {
  const report = state && state.report;
  if (!report || report.group !== "selected" || (report.mode !== "siwc" && report.mode !== "fingerprint")) return null;
  const method = report.mode === "siwc" ? "SIWC" : "指纹";
  const threshold = Date.parse(report.started || "");
  const findings = [];
  for (const account of accounts || []) {
    const history = state.history && state.history[account.id] || [];
    for (let index = history.length - 1; index >= 0; index--) {
      const finding = history[index];
      if (!finding || finding.method !== method) continue;
      const at = Date.parse(finding.at || "");
      if (Number.isFinite(threshold) && Number.isFinite(at) && at < threshold) continue;
      findings.push({account, finding});
      break;
    }
  }
  const counts = {normal:0, risk:0, unknown:0};
  for (const item of findings) {
    const verdict = item.finding.verdict;
    counts[Object.prototype.hasOwnProperty.call(counts, verdict) ? verdict : "unknown"]++;
  }
  const total = Number.isFinite(report.total) ? report.total : findings.length;
  const done = Number.isFinite(report.done) ? report.done : findings.length;
  return {
    mode: report.mode,
    label: testModeLabel(report.mode),
    method,
    report,
    findings,
    counts,
    total,
    done,
    hasProblems: !!report.error || counts.risk > 0 || counts.unknown > 0 || done < total || findings.length < total,
  };
}

if (typeof module !== "undefined") {
  module.exports = {
    parseRows,
    matchedFiles,
    normalizeTwoFA,
    accountActions,
    filterAccounts,
    accountNeedsAttention,
    verdictLabel,
    testModeLabel,
    summarizeTestReport,
  };
}
