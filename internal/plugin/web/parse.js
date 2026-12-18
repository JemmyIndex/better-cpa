"use strict";

// Keep only the address and validation result. No reversible representation
// of the password or second factor leaves this function.
function parseRows(text) {
  if (text.length > 1024 * 1024) throw Error("粘贴内容超过 1 MiB");
  const seen = new Set(), rows = [];
  for (const [index, raw] of text.split(/\r\n?|\n/).entries()) {
    if (!raw.trim()) continue;
    if (rows.length === 500) throw Error("每次最多解析 500 行");
    const line = raw.trim().replace(/^\[([^\]\n]+)\]\(mailto:[^)\n]*\)/i, "$1")
      .replace(/\\([*_\[\]\\])/g, "$1");
    const first = line.indexOf("----"), last = line.lastIndexOf("----");
    const email = first < 0 ? "" : line.slice(0, first).trim().toLowerCase();
    const validEmail = /^[^\s@<>[\]]+@[^\s@<>[\]]+\.[^\s@<>[\]]+$/.test(email) && email.length <= 254;
    let error = "";
    if (!validEmail || first === last) error = "请检查邮箱和分隔符";
    else if (last <= first + 4) error = "密码为空";
    else if (!/^[A-Z2-7]{16,128}={0,6}$/i.test(line.slice(last + 4).replace(/\s/g, ""))) error = "2FA 格式无效";
    else if (seen.has(email)) error = "重复行";
    else seen.add(email);
    rows.push({line: index+1, email: validEmail ? email : "", error});
  }
  return rows;
}

function matchedFiles(rows, accounts) {
  return rows.map(row => {
    const files = accounts.filter(a => a.email.trim().toLowerCase() === row.email);
    const reason = row.error || (files.length > 1 ? "多个同名邮箱，未关联" : files.length ? "" : "未找到 OAuth 文件");
    return {...row, reason, file: reason ? null : files[0]};
  });
}
if (typeof module !== "undefined") module.exports = {parseRows, matchedFiles};
