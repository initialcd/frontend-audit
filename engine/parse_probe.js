/**
 * AST 解析可行性探针。
 *
 * 在把语义分析引入检测内核之前，先用真实采集样本回答三个事实问题：
 *   1. 解析成功率是多少？压缩代码里常混着无 sourcemap 的畸形产物。
 *   2. 单文件耗时在什么量级？千级文件的站点要不要跑几分钟。
 *   3. 需要哪种插件组合？对压缩后的 JS 开 typescript 插件，`a < b > c` 会被
 *      误判成类型参数，反而制造解析失败——所以默认集必须最小。
 *
 * 用法：
 *   node parse_probe.js <file...>
 *   node parse_probe.js --map <file.map> [--map b.map]
 *   node parse_probe.js --json out.json <file...> --map x.map
 */
import { readFileSync, writeFileSync } from 'node:fs';
import babel from '@babel/parser';

const { parse } = babel;

// 现代语法（可选链、类字段、顶层 await 等）在 Babel 7.29 已是默认，不必列插件；
// 列了反而可能因插件名变更而报 unknown plugin，让探针自己失败。
const BASE = {
  sourceType: 'unambiguous',
  errorRecovery: false,
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  allowSuperOutsideMethod: true,
  allowUndeclaredExports: true,
  allowImportExportEverywhere: true,
  attachComment: false, // 大文件带注释会显著吃内存，语义分析不需要注释
  ranges: false,
  tokens: false,
};

// 由窄到宽：先按纯 JS 解析，失败再认为它是 TS 或非 JSX。
const CONFIGS = [
  ['js+jsx', ['jsx', 'decorators-legacy']],
  ['ts+jsx', ['jsx', 'typescript', 'decorators-legacy']],
  ['plain', ['decorators-legacy']],
];

function tryParse(code, plugins) {
  const t0 = performance.now();
  const ast = parse(code, { ...BASE, plugins });
  return { ast, ms: performance.now() - t0 };
}

function parseAny(code, preferTs = false) {
  const order = preferTs ? [CONFIGS[1], CONFIGS[0], CONFIGS[2]] : CONFIGS;
  let lastErr = null;
  for (const [name, plugins] of order) {
    try {
      const { ast, ms } = tryParse(code, plugins);
      return { ok: true, config: name, ms, body: ast.program.body.length, end: ast.end };
    } catch (err) {
      lastErr = { config: name, message: String(err && err.message || err).slice(0, 300) };
    }
  }
  return { ok: false, error: lastErr };
}

/** 从 .vue 单文件组件里取出 script 块（含 <script setup>），并识别 lang。 */
function extractVueScript(code) {
  const m = code.match(/<script\b([^>]*)>([\s\S]*?)<\/script>/i);
  if (!m) return null;
  const lang = (m[1].match(/lang\s*=\s*["']([^"']+)["']/) || [])[1] || 'js';
  return { code: m[2], preferTs: /^tsx?$/i.test(lang) };
}

function pickKind(file) {
  const lower = file.toLowerCase();
  if (lower.endsWith('.vue')) return 'vue';
  if (lower.endsWith('.ts') || lower.endsWith('.tsx')) return 'ts';
  return 'js';
}

function okResult(label, kind, src, r, via) {
  return {
    label, kind, ok: true, config: r.config, via, bytes: src.length,
    body: r.body, ms: Math.round(r.ms * 100) / 100,
  };
}

function runOne(label, code, kind) {
  if (!code || !code.trim()) {
    return { label, kind, skipped: 'empty' };
  }
  // 同一个组件在 webpack sourcemap 里常有两条记录：`./src/X.vue` 是编译产物
  // （render 函数，本身是合法 ES 模块），`src/X.vue` 才是含 <script> 的 SFC 原文。
  // 所以必须先按原样解析，失败才退回提取 script 块——顺序反了会把编译产物
  // 误判成"没有 script 块"而整体跳过，白丢一半可分析代码。
  const direct = parseAny(code, kind === 'ts');
  if (direct.ok) return okResult(label, kind, code, direct, 'direct');

  if (kind === 'vue') {
    const sfc = extractVueScript(code);
    if (!sfc) {
      return {
        label, kind, ok: false, bytes: code.length, error: direct.error,
        note: 'no-script-block',
      };
    }
    const r = parseAny(sfc.code, sfc.preferTs);
    if (r.ok) return okResult(label, kind, sfc.code, r, 'sfc-script');
    return { label, kind, ok: false, bytes: sfc.code.length, error: r.error, note: 'sfc-script' };
  }
  return { label, kind, ok: false, bytes: code.length, error: direct.error };
}

/** webpack 的 UMD 包装模板等不是真实文件，只是 sourcemap 里的占位 source。 */
function isPseudoSource(src) {
  return /\/webpack\/[^/]+$/.test(src) && !/\.[a-z0-9]+$/i.test(src);
}

function expandMap(file) {
  const map = JSON.parse(readFileSync(file, 'utf8'));
  const sources = map.sources || [];
  const contents = map.sourcesContent || [];
  const out = [];
  const pseudo = [];
  for (let i = 0; i < sources.length; i += 1) {
    const src = sources[i] || `#${i}`;
    const content = contents[i];
    if (isPseudoSource(src)) { pseudo.push(`${file}::${src}`); continue; }
    if (typeof content !== 'string' || !content) continue;
    out.push({ label: `${file}::${src}`, code: content, kind: pickKind(src) });
  }
  return { jobs: out, pseudo };
}

function pct(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * p));
  return sorted[idx];
}

function main(argv) {
  const files = [];
  const maps = [];
  let jsonOut = '';
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--map') { maps.push(argv[++i]); continue; }
    if (a === '--json') { jsonOut = argv[++i]; continue; }
    files.push(a);
  }
  if (!files.length && !maps.length) {
    console.error('用法: node parse_probe.js <file...> | --map <file.map> [--json out.json]');
    return 2;
  }

  const jobs = [];
  for (const f of files) {
    jobs.push({ label: f, code: readFileSync(f, 'utf8'), kind: pickKind(f) });
  }
  const pseudoSources = [];
  for (const m of maps) {
    try {
      const { jobs: expanded, pseudo } = expandMap(m);
      jobs.push(...expanded);
      pseudoSources.push(...pseudo);
    } catch (err) {
      jobs.push({ label: m, kind: 'map', skipped: `read-error: ${err.message}` });
    }
  }

  const results = [];
  const tAll = performance.now();
  for (const j of jobs) {
    results.push(j.skipped
      ? { label: j.label, kind: j.kind, skipped: j.skipped }
      : runOne(j.label, j.code, j.kind));
  }
  const totalMs = Math.round(performance.now() - tAll);

  const done = results.filter((r) => r.ok !== undefined);
  const ok = done.filter((r) => r.ok);
  const failed = done.filter((r) => r.ok === false);
  const skipped = results.filter((r) => r.skipped);
  const times = ok.map((r) => r.ms).sort((a, b) => a - b);
  const byConfig = {};
  const byKind = {};
  for (const r of ok) {
    byConfig[r.config] = (byConfig[r.config] || 0) + 1;
    byKind[r.kind] = byKind[r.kind] || { ok: 0, failed: 0 };
    byKind[r.kind].ok += 1;
  }
  for (const r of failed) {
    byKind[r.kind] = byKind[r.kind] || { ok: 0, failed: 0 };
    byKind[r.kind].failed += 1;
  }

  const summary = {
    files: results.length,
    parsed: ok.length,
    failed: failed.length,
    skipped: skipped.length,
    pseudoSources: pseudoSources.length,
    successRate: done.length ? Math.round((ok.length / done.length) * 10000) / 100 : 0,
    wallClockMs: totalMs,
    perFileMs: {
      avg: times.length ? Math.round((times.reduce((a, b) => a + b, 0) / times.length) * 100) / 100 : 0,
      p50: pct(times, 0.5),
      p95: pct(times, 0.95),
      max: times.length ? times[times.length - 1] : 0,
    },
    byConfig,
    byKind,
    failures: failed.slice(0, 20),
    slowest: ok.slice().sort((a, b) => b.ms - a.ms).slice(0, 8)
      .map((r) => ({ label: r.label.slice(-90), kind: r.kind, bytes: r.bytes, ms: r.ms })),
    skippedSamples: skipped.slice(0, 10),
  };

  if (jsonOut) writeFileSync(jsonOut, JSON.stringify(summary, null, 2), 'utf8');
  console.log(JSON.stringify(summary, null, 2));
  return failed.length ? 1 : 0;
}

process.exitCode = main(process.argv.slice(2));
