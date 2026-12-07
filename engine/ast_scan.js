/**
 * 语义确认引擎：判断一个字符串字面量处在什么语义上下文。
 *
 * 要解决的问题有实测数据撑着：在上一个真实目标上，13 条发现里 11 条是库版本号，
 * precision 0.154。根因不是正则写得差——`'3.29.1'` 和 `'AKIA...'` 在字符层面
 * 是同一种东西，都是引号里的一段字。差别在它被赋给了谁：赋给 `config.apiKey`
 * 的是凭证，赋给 `version` 的是依赖版本号。只有语法树能回答"赋给了谁"。
 *
 * 协议：JSON Lines，一行一个请求，一行一个响应。
 *   请求 {"id":"1","code":"...","hits":[{"value":"3.29.1","line":12}]}
 *   响应 {"id":"1","ok":true,"verdicts":[...],"stats":{...}}
 *
 * 铁律：AST 是确认器，不是过滤器。命中不到字面量时返回 no-literal-match，
 * 由上游保留原判定——宁可留一条噪音，也不能因为解析器没看懂就丢掉真凭证。
 *
 * 单独跑自检：node ast_scan.js --selftest
 */
import { readFileSync } from 'node:fs';
import readline from 'node:readline';
import babel from '@babel/parser';

const { parse } = babel;

// 现代语法在 Babel 7.29 已是默认，插件只留 JSX 与装饰器；对压缩代码开
// typescript 插件会让 `a < b > c` 被误判成类型参数，反而制造解析失败。
const PARSE_OPTS = {
  sourceType: 'unambiguous',
  errorRecovery: false,
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  allowSuperOutsideMethod: true,
  allowUndeclaredExports: true,
  allowImportExportEverywhere: true,
  attachComment: false,
  ranges: false,
  tokens: false,
};

const JS_PLUGINS = ['jsx', 'decorators-legacy'];
const TS_PLUGINS = ['jsx', 'typescript', 'decorators-legacy'];

// 归一化后比较，所以 api_key / apiKey / API-KEY 都能命中
const CREDENTIAL_WORDS = [
  'secret', 'apikey', 'token', 'password', 'passwd', 'pwd', 'credential',
  'accesskey', 'privatekey', 'signkey', 'appkey', 'authkey', 'sessionkey',
  'aeskey', 'encryptkey', 'licensekey',
];

// 只有字段名精确等于这些才算"版本号语义"。子串匹配在这里是致命的：
// `server` 含 `ver`、`context` 含 `text`，一旦按 includes 判断，
// 一个叫 serverSecret 的真凭证会被判成噪音丢掉。
const VERSION_NAMES = new Set(['version', 'ver', 'versionnumber']);

const VERSION_SHAPE = /^\d+\.\d+(\.\d+)?([-+][\w.]+)?$/;

function norm(s) {
  return String(s || '').toLowerCase().replace(/[_\-\s]/g, '');
}

/** 把 `cfg.apiKey` / `initAMapApiLoader(uiVersion)` 拆成独立 token。 */
function pathTokens(path) {
  return String(path || '')
    .split(/[.()\[\],\s]+/)
    .filter(Boolean)
    .map(norm);
}

/** 凭据判断刻意偏宽松：把噪音认成凭证只是留一条待确认项，反之会丢掉真凭证。 */
function isCredentialName(path) {
  return pathTokens(path).some((t) => CREDENTIAL_WORDS.some((w) => t === w || t.startsWith(w) || t.endsWith(w)));
}

function isVersionName(path) {
  return pathTokens(path).some((t) => VERSION_NAMES.has(t));
}

/** 把标识符 / 成员表达式还原成可读路径，例如 `t.version`、`module.exports.apiKey`。 */
function memberName(node) {
  if (!node) return '';
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'ThisExpression') return 'this';
  if (node.type === 'MemberExpression') {
    const left = memberName(node.object);
    const right = node.computed ? String(node.property?.value ?? '') : memberName(node.property);
    return left ? `${left}.${right}` : right;
  }
  return '';
}

const SKIP_KEYS = new Set([
  'loc', 'start', 'end', 'range', 'type', 'extra', 'leadingComments',
  'trailingComments', 'innerComments', 'comments', 'regex',
]);

/**
 * 收集字面量及其祖先链。
 *
 * 不用 @babel/traverse：它要建立完整作用域链，对只做"谁承载了这个字面量"的
 * 判断是过度开销。手写递归在 898KB 的压缩 vendor 上快一个量级。
 */
function collectLiterals(ast, onLiteral) {
  const ancestors = [];

  function walk(node) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const child of node) walk(child);
      return;
    }
    if (typeof node.type !== 'string') return;
    if (node.type === 'StringLiteral' || node.type === 'DirectiveLiteral') {
      onLiteral(node, ancestors.slice());
    }
    ancestors.push(node);
    for (const key of Object.keys(node)) {
      if (SKIP_KEYS.has(key)) continue;
      const val = node[key];
      if (val && typeof val === 'object') walk(val);
    }
    ancestors.pop();
  }

  walk(ast);
}

/** 从祖先链回溯，回答"这个字面量最终赋给了谁 / 传给了谁 / 和谁比较"。 */
function assignPath(ancestors, literal) {
  const parts = [];
  let prev = literal;
  for (let i = ancestors.length - 1; i >= 0; i -= 1) {
    const a = ancestors[i];
    if (a.type === 'ObjectProperty' && a.value === prev) {
      const key = a.computed ? String(a.key?.value ?? '') : memberName(a.key);
      parts.unshift(key);
      prev = a;
      continue;
    }
    if (a.type === 'ObjectExpression') { prev = a; continue; }
    if (a.type === 'VariableDeclarator') {
      parts.unshift(memberName(a.init === prev ? a.id : a.id));
      return { path: parts.filter(Boolean).join('.'), form: 'variable' };
    }
    if (a.type === 'AssignmentExpression' && a.right === prev) {
      parts.unshift(memberName(a.left));
      return { path: parts.filter(Boolean).join('.'), form: 'assign' };
    }
    if (a.type === 'CallExpression') {
      const callee = memberName(a.callee);
      const args = parts.filter(Boolean).join('.');
      return { path: args ? `${callee}(${args})` : `${callee}()`, form: 'argument' };
    }
    if (a.type === 'BinaryExpression' || a.type === 'UnaryExpression') {
      return { path: parts.filter(Boolean).join('.') || '(comparison)', form: 'comparison' };
    }
    if (a.type === 'ReturnStatement') {
      return { path: parts.filter(Boolean).join('.') || '(return)', form: 'return' };
    }
    if (a.type === 'ArrayExpression') { prev = a; continue; }
    break;
  }
  return { path: parts.filter(Boolean).join('.'), form: 'unknown' };
}

/**
 * 判定一条命中。
 *
 * 评分不是置信度，是"建议上游怎么处置"的依据：
 * boost = 语义证据加强了它，drop = 语义上下文说明它是噪音。
 */
function classify(literal, ancestors) {
  const { path, form } = assignPath(ancestors, literal);
  const value = String(literal.value ?? '');
  const versionShape = VERSION_SHAPE.test(value);

  // 比较运算与日志调用：形态本身就说明它不承载凭据，先排除
  if (form === 'comparison') {
    return { risk: 'comparison', score: 0.2, suggest: 'drop', assign: path,
             note: '参与比较运算的字面量，通常是判断条件而非凭据' };
  }
  if (form === 'argument' && /console|logger|log$/i.test(path.split('(')[0] || '')) {
    return { risk: 'log', score: 0.15, suggest: 'drop', assign: path,
             note: '仅作为日志调用的实参出现' };
  }

  // 名字优先于形态：赋给 apiKey 的即使长得像版本号也是凭证
  if (isCredentialName(path)) {
    return { risk: 'credential', score: 0.95, suggest: 'boost', assign: path,
             note: `赋给凭据语义字段 ${path}` };
  }

  // 版本号语义：字段名是 version，或值本身符合 x.y[.z] 形状。
  // 这一条是压掉噪音的主力——真实样本里 11/13 的发现是库版本号。
  if (isVersionName(path) || versionShape) {
    return { risk: 'version', score: 0.05, suggest: 'drop', assign: path,
             note: `版本号语义（${path || '值形状'}），不构成凭据泄露` };
  }

  if (form === 'argument') {
    const callee = path.split('(')[0] || '';
    return { risk: 'argument', score: 0.55, suggest: 'keep', assign: path,
             note: `作为 ${callee}() 的实参传入` };
  }
  if (form === 'variable' || form === 'assign' || form === 'return') {
    return { risk: 'config', score: 0.5, suggest: 'keep', assign: path,
             note: `赋值于 ${path || '匿名位置'}，需人工确认用途` };
  }
  return { risk: 'unknown', score: 0.5, suggest: 'keep', assign: path,
           note: '未能确定承载位置，保留原判定' };
}

function parseAny(code, preferTs) {
  const configs = preferTs
    ? [TS_PLUGINS, JS_PLUGINS]
    : [JS_PLUGINS, TS_PLUGINS];
  let lastErr = null;
  for (const plugins of configs) {
    try {
      return { ok: true, ast: parse(code, { ...PARSE_OPTS, plugins }) };
    } catch (err) {
      lastErr = String(err?.message || err).slice(0, 300);
    }
  }
  return { ok: false, error: lastErr };
}

/** 从 .vue 里取 script 块；编译产物（render 函数）会被上层先直接解析掉，不会走到这。 */
function extractVueScript(code) {
  const m = code.match(/<script\b([^>]*)>([\s\S]*?)<\/script>/i);
  if (!m) return null;
  const lang = (m[1].match(/lang\s*=\s*["']([^"']+)["']/) || [])[1] || 'js';
  return { code: m[2], preferTs: /^tsx?$/i.test(lang) };
}

function scanRequest(req) {
  const code = String(req.code || '');
  const hits = Array.isArray(req.hits) ? req.hits : [];
  const isVue = String(req.url || '').toLowerCase().endsWith('.vue');

  let parsed = parseAny(code, /\.tsx?$/i.test(req.url || ''));
  if (!parsed.ok && isVue) {
    const sfc = extractVueScript(code);
    if (sfc) parsed = parseAny(sfc.code, sfc.preferTs);
  }
  if (!parsed.ok) {
    return {
      id: req.id, ok: false, parse_error: parsed.error,
      verdicts: hits.map((h) => ({
        value: h.value, line: h.line, risk: 'unknown', score: 0.5,
        suggest: 'keep', assign: '', note: '解析失败，保留原判定',
      })),
      stats: { literals: 0, matched: 0 },
    };
  }

  // 同一段字面量可能在文件里出现多次；按值建索引，避免对每条命中全树重扫
  const byValue = new Map();
  let literalCount = 0;
  collectLiterals(parsed.ast, (literal, ancestors) => {
    literalCount += 1;
    const v = String(literal.value ?? '');
    if (!v) return;
    if (!byValue.has(v)) byValue.set(v, []);
    byValue.get(v).push({ literal, ancestors });
  });

  const verdicts = [];
  for (const hit of hits) {
    const candidates = byValue.get(String(hit.value ?? '')) || [];
    if (!candidates.length) {
      verdicts.push({
        value: hit.value, line: hit.line, risk: 'unknown', score: 0.5,
        suggest: 'keep', assign: '', note: '解析成功但未找到等值字面量（可能是拼接字符串），保留原判定',
      });
      continue;
    }
    // 行号只用于在多个同值字面量里挑最可能的那一个
    let chosen = candidates[0];
    if (hit.line) {
      const exact = candidates.find((c) => c.literal.loc?.start?.line === hit.line);
      if (exact) chosen = exact;
    }
    const verdict = classify(chosen.literal, chosen.ancestors);
    verdicts.push({
      value: hit.value,
      line: chosen.literal.loc?.start?.line || hit.line,
      occurrences: candidates.length,
      ...verdict,
    });
  }

  return {
    id: req.id, ok: true, verdicts,
    stats: { literals: literalCount, matched: verdicts.filter((v) => v.assign !== undefined).length },
  };
}

// ---------- 自检：判定表就是行为契约，改词表或改路径回溯必须同步核对 ----------

const SELFTEST = [
  ['var cfg = {apiKey: "AKIAIOSFODNN7EXAMPLE"};', 'AKIAIOSFODNN7EXAMPLE', 'credential'],
  ['var pkg = {version: "3.29.1"};', '3.29.1', 'version'],
  ['element.version = "3.29.1";', '3.29.1', 'version'],
  ['console.log("AKIAIOSFODNN7EXAMPLE");', 'AKIAIOSFODNN7EXAMPLE', 'log'],
  ['if (t === "AKIAIOSFODNN7EXAMPLE") {}', 'AKIAIOSFODNN7EXAMPLE', 'comparison'],
  ['var conf = {api_key: "abcd1234efgh5678"};', 'abcd1234efgh5678', 'credential'],
  ['module.exports = {secret: "s3cr3t-value"};', 's3cr3t-value', 'credential'],
  // 回归：server 含 "ver"，不能被判成版本号把真凭证丢掉
  ['var s = {serverSecret: "AKIAIOSFODNN7EXAMPLE"};', 'AKIAIOSFODNN7EXAMPLE', 'credential'],
  // 回归：context 含 "text"，不能被判成界面文案丢掉
  ['var c = {context: "AKIAIOSFODNN7EXAMPLE"};', 'AKIAIOSFODNN7EXAMPLE', 'config'],
  // 回归：作为实参传入的版本号，位置不能盖过值形状
  ['initLoader("1.1");', '1.1', 'version'],
  ['register("3.29.1");', '3.29.1', 'version'],
];

function selftest() {
  let pass = 0;
  for (const [code, value, expected] of SELFTEST) {
    const r = scanRequest({ id: 't', url: 'x.js', code, hits: [{ value }] });
    const got = r.verdicts[0]?.risk;
    const ok = got === expected;
    if (ok) pass += 1;
    else {
      console.error(`FAIL expected=${expected} got=${got} assign=${r.verdicts[0]?.assign} code=${code}`);
    }
  }
  console.log(`${pass}/${SELFTEST.length} passed`);
  return pass === SELFTEST.length ? 0 : 1;
}

async function serveStdin() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const text = line.trim();
    if (!text) continue;
    let req;
    try {
      req = JSON.parse(text);
    } catch (err) {
      process.stdout.write(`${JSON.stringify({ id: null, ok: false, error: `bad-json: ${err.message}` })}\n`);
      continue;
    }
    let res;
    try {
      res = scanRequest(req);
    } catch (err) {
      res = { id: req.id, ok: false, error: String(err?.message || err).slice(0, 300) };
    }
    process.stdout.write(`${JSON.stringify(res)}\n`);
  }
}

if (process.argv.includes('--selftest')) {
  process.exitCode = selftest();
} else if (process.argv.includes('--once')) {
  // 一次性模式：读一个 JSON 文件，结果打到 stdout，便于手工排查
  const file = process.argv[process.argv.indexOf('--once') + 1];
  const req = JSON.parse(readFileSync(file, 'utf8'));
  process.stdout.write(`${JSON.stringify(scanRequest(req), null, 2)}\n`);
} else {
  serveStdin();
}
