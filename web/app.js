const $ = (id) => document.getElementById(id);
let pollTimer = null;
let startedAt = null;
let currentStatus = "idle";
let currentScanId = "";        // 当前展示的任务号：一旦变化就清空结果区，避免新旧任务串台
let cancelSince = 0;           // 进入"取消中"的时间戳，用于判断是否卡住
let liveMode = "";             // 当前正在跑的任务实际使用的模式
let restoredModeApplied = "";  // 已为哪个恢复来源对齐过界面模式（每个来源只对齐一次）
let lastLiveLoad = 0; // 运行中结果表刷新的节流时间戳（2s 一次，避免大表高频重建）
let llmAvailable = false;
let renderReady = false;      // Playwright 是否真的可用（不可用时渲染选项形同虚设）
let currentMode = "download"; // download | audit
let liveSaveFiles = false;    // 当前运行/最近一次任务是否在审计时落盘前端代码
let restoreDismissed = false; // 用户点过「知道了」，本次历史结果提示条不再自动弹出
let restoreMsg = "";          // 「重新载入磁盘结果」的失败原因 / 成功回执，优先于默认来源文案显示
let restoreMsgErr = false;    // restoreMsg 是不是错误（决定提示条文字颜色）
let lastStatus = null;        // 最近一次 /api/scan/status 的快照，供提示条在轮询之外重算用
const RESTORE_LOADING = "正在重新扫描磁盘并载入历史结果…";

const ACTIVE = ["running", "paused", "cancelling"];
const isActive = (s) => ACTIVE.includes(s);

// 渲染下拉的实时说明：把"选了但没生效"的情况直接写在界面上
function updateRenderHint() {
  const hint = $("render-hint");
  const mode = $("render_mode").value;
  if (mode === "off") {
    hint.textContent = "已关闭渲染：只抓 HTML 里静态写着的资源，SPA 运行时动态加载的 chunk 抓不到";
    hint.style.color = "";
    return;
  }
  if (!renderReady) {
    hint.textContent = "[!] Playwright 不可用，该选项当前无效（不会真的渲染）。"
      + "安装：pip install playwright && python -m playwright install chromium";
    hint.style.color = "var(--err)";
    return;
  }
  hint.textContent = mode === "full"
    ? "所有 HTML 页面都会启动浏览器渲染：覆盖最全，最慢"
    : "仅当页面是 SPA 空壳（正文很短 + 有外链脚本）时才渲染";
  hint.style.color = "";
  if ($("offline").checked) {
    hint.textContent += "；离线模式已开：渲染会阻断白名单外的全部请求，不会卡在外网 CDN 上";
  }
}

// 离线模式联动：勾上就把 LLM / JSON 审计 / 代理一起关掉并锁住
function applyOfflineUI() {
  const on = $("offline").checked;
  if (on) {
    $("llm").checked = false;
    $("audit_json").checked = false;
    $("proxy").checked = false;
  }
  $("llm").disabled = on || !llmAvailable;
  $("proxy").disabled = on;
  syncAuditJson();
  updateRenderHint();
}

// ---------- 初始化 ----------
async function init() {
  try {
    const cfg = await fetchJSON("/api/config");
    $("depth").value = cfg.max_depth;
    $("concurrency").value = cfg.concurrency;
    $("qps").value = cfg.per_domain_qps;
    llmAvailable = !!cfg.llm_available;
    $("llm").checked = cfg.llm_enabled && cfg.llm_available;
    $("audit_json").checked = !!cfg.audit_json;
    $("proxy").checked = cfg.proxy_enabled;
    $("verify_tls").checked = cfg.verify_tls !== false;
    $("offline").checked = !!cfg.offline;
    $("render_mode").value = cfg.render_mode || "hybrid";
    // 自动登录：默认值来自 config.yaml，界面上改动只影响本次任务
    $("login_enabled").checked = !!cfg.login_enabled;
    $("login_user").value = cfg.login_username || "";
    $("login_url").value = cfg.login_url || "";
    $("row-login").style.display = $("login_enabled").checked ? "" : "none";
    refreshLoginState();
    renderReady = !!cfg.render_ready;
    updateRenderHint();
    $("live-concurrency").value = cfg.concurrency;
    $("live-depth").value = cfg.max_depth;
    const llmBadge = $("badge-llm");
    llmBadge.textContent = "DeepSeek: " + (llmAvailable ? "已配置" : "未配置");
    llmBadge.className = "badge " + (llmAvailable ? "on" : "off");
    if (!llmAvailable) {
      $("llm").disabled = true;
      $("llm").title = "未配置 DEEPSEEK_API_KEY，请在 config.yaml 设置";
    }
    syncAuditJson();
    const proxyBadge = $("badge-proxy");
    proxyBadge.textContent = "代理: " + (cfg.proxy_enabled ? "开" : "关");
    proxyBadge.className = "badge " + (cfg.proxy_enabled ? "on" : "off");
    applyOfflineUI();
    applyMode("download");
  } catch (e) {
    setStatus("加载配置失败：" + e, true);
  }
  // 页面加载后必须自己拉一次状态：否则刷新页面时轮询根本没启动，
  // 结果表是空的、导出按钮停在 HTML 里的 disabled 初值——任务明明跑完了也导不出来。
  ensurePolling();
}

function syncAuditJson() {
  $("audit_json").disabled = $("llm").disabled || !$("llm").checked;
}

// ---------- 模式切换：控制哪些控件与选项卡可见 ----------
function applyMode(mode) {
  currentMode = mode;
  const isDownload = mode === "download";

  document.querySelectorAll(".audit-only").forEach((el) => {
    el.style.display = isDownload ? "none" : "";
  });
  $("offline-note").style.display = isDownload ? "" : "none";
  $("offline-note-audit").style.display = (!isDownload && !llmAvailable) ? "" : "none";
  syncFileVisibility();

  const badge = $("badge-mode");
  badge.textContent = "模式: " + (isDownload ? "仅下载（离线可用）" : "审计");
  badge.className = "badge " + (isDownload ? "on" : "");

  document.querySelectorAll(".mode-card").forEach((c) => {
    c.classList.toggle("active", c.dataset.mode === mode);
  });

  // 切到隐藏选项卡时回到进度页，避免停留在不存在的内容上
  const active = document.querySelector(".tab.active");
  if (active && active.classList.contains("audit-only") && isDownload) switchTab("progress");

  // 运行中改模式不打断当前任务：按钮文案与提示需要跟着刷新
  updateControls(currentStatus);
}

// 文件选项卡与保存目录：下载模式始终显示；审计模式只在勾选「同时保存前端代码」时显示。
// 同时以任务的真实状态为准（liveSaveFiles），避免"界面切到审计但后台任务还在下载"时把文件藏掉。
function syncFileVisibility() {
  const showFiles = currentMode === "download" || liveSaveFiles;
  document.querySelectorAll(".file-only").forEach((el) => {
    el.style.display = showFiles ? "" : "none";
  });
  $("card-downloaded").style.display = showFiles ? "" : "none";
  const saveOn = currentMode === "download" || $("save_files").checked;
  $("row-outdir").style.display = saveOn ? "" : "none";
  $("outdir-label").textContent = currentMode === "download" ? "下载输出目录" : "代码保存目录";
  $("out_dir").placeholder = currentMode === "download"
    ? "downloads-ui"
    : "留空 = downloads-audit/<任务号>";
  const active = document.querySelector(".tab.active");
  if (!showFiles && active && active.classList.contains("file-only")) switchTab("progress");
}

document.querySelectorAll('input[name="mode"]').forEach((r) =>
  r.addEventListener("change", () => applyMode(r.value))
);

// ---------- 标签切换 ----------
document.querySelectorAll(".tab").forEach((t) =>
  t.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
    document.querySelectorAll(".tab-pane").forEach((x) => x.classList.remove("active"));
    t.classList.add("active");
    $("tab-" + t.dataset.tab).classList.add("active");
  })
);

// ---------- LLM 开关联动 JSON 审计 ----------
$("llm").addEventListener("change", syncAuditJson);
$("render_mode").addEventListener("change", updateRenderHint);
$("offline").addEventListener("change", applyOfflineUI);
$("save_files").addEventListener("change", syncFileVisibility);

// 自动登录：勾选后才展开账号密码输入框，不用时不占地方
$("login_enabled").addEventListener("change", () => {
  $("row-login").style.display = $("login_enabled").checked ? "" : "none";
});

// ---------- 登录态（受控浏览器采集 / 手动粘贴）----------
// 适用登录页带验证码、滑块、短信的场景：人工登录完成后，把会话取走复用。
function renderLoginState(st, extra) {
  const el = $("login-state-summary");
  const lines = [];
  if (st.has_state) {
    const src = st.source === "cdp" ? "浏览器采集" : "手动粘贴";
    lines.push("已保存 " + st.cookie_count + " 个 cookie（" + src + "，" + st.saved_at + "）");
    if (st.names && st.names.length) lines.push("含 " + st.names.join("、"));
  } else {
    lines.push("尚未保存登录态");
  }
  if (st.session && st.session.note) lines.push(st.session.note);
  el.textContent = lines.join(" ｜ ");
  el.className = "state-line" + (st.has_state ? " ok" : "");

  const hint = $("grab-hint");
  if (extra && extra.detail) {
    hint.textContent = extra.detail + ((extra.warnings && extra.warnings.length)
      ? "（" + extra.warnings.join("；") + "）" : "");
    hint.style.color = extra.ok ? "var(--ok)" : "var(--err)";
  } else if (extra && extra.error) {
    hint.textContent = extra.error;
    hint.style.color = "var(--err)";
  }
}

async function refreshLoginState() {
  try {
    renderLoginState(await fetchJSON("/api/login/state"));
  } catch (e) { /* 配置加载阶段失败不阻断 */ }
}

$("grab-launch").addEventListener("click", async () => {
  const hint = $("grab-hint");
  hint.textContent = "正在启动受控浏览器…（首次可能要几秒）";
  hint.style.color = "";
  try {
    const st = await fetchJSON("/api/login/launch", {
      method: "POST",
      body: { seeds: $("seeds").value, url: $("login_url").value.trim() },
    });
    renderLoginState(st, st.error ? { error: st.error } : { ok: true, detail: st.session && st.session.note });
  } catch (e) {
    renderLoginState({}, { error: "启动失败：" + e });
  }
});

$("grab-read").addEventListener("click", async () => {
  const hint = $("grab-hint");
  hint.textContent = "正在读取登录态…";
  hint.style.color = "";
  try {
    const st = await fetchJSON("/api/login/grab", {
      method: "POST",
      body: { domains: $("domains").value },
    });
    renderLoginState(st, st.error ? { error: st.error } : st);
  } catch (e) {
    renderLoginState({}, { error: "读取失败：" + e });
  }
});

$("cookie-save").addEventListener("click", async () => {
  const text = $("cookie-paste").value.trim();
  if (!text) return alert("请先粘贴 Cookie 字符串，形如 JSESSIONID=xxx; token=yyy");
  try {
    const st = await fetchJSON("/api/login/paste", {
      method: "POST",
      body: { text: text, domains: $("domains").value },
    });
    if (!st.error && st.ok) $("cookie-paste").value = "";
    renderLoginState(st, st.error ? { error: st.error } : st);
  } catch (e) {
    renderLoginState({}, { error: "保存失败：" + e });
  }
});

$("grab-clear").addEventListener("click", async () => {
  if (!confirm("确定清除已保存的登录态？\n\n清除后扫描将不再携带该会话。")) return;
  try {
    const st = await fetchJSON("/api/login/clear", { method: "POST" });
    renderLoginState(st, { ok: true, detail: "已清除登录态" });
  } catch (e) {
    renderLoginState({}, { error: "清除失败：" + e });
  }
});

// 诊断：各浏览器 cookie 数据库的加密格式，用来解释"为什么不能直接读浏览器 cookie"
$("grab-probe").addEventListener("click", async () => {
  const hint = $("grab-hint");
  hint.textContent = "正在检测本机浏览器…";
  hint.style.color = "";
  try {
    const r = await fetchJSON("/api/login/probe");
    if (r.error) {
      hint.textContent = r.error;
      hint.style.color = "var(--err)";
      return;
    }
    const rows = r.reports || [];
    if (!rows.length) {
      hint.textContent = "没检测到 Chromium 系浏览器的 cookie 数据库";
      hint.style.color = "var(--err)";
      return;
    }
    hint.textContent = rows.map((x) =>
      x.browser + "/" + x.profile + "：" + (x.total || 0) + " 条，" + (x.format || "未知") +
      (x.detail ? "（" + x.detail + "）" : "")).join("　｜　");
    hint.style.color = "";
  } catch (e) {
    hint.textContent = "检测失败：" + e;
    hint.style.color = "var(--err)";
  }
});

// ---------- 从种子提取域名 ----------
$("extract-domains").addEventListener("click", () => {
  const lines = $("seeds").value.split(/\r?\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith("#"));
  const hosts = new Set();
  for (const l of lines) {
    let h = "";
    try {
      // 种子可能只写了 IP 或主机名，补个协议再解析
      h = new URL(l.includes("://") ? l : "http://" + l).hostname;
    } catch {}
    if (h) hosts.add(h);
  }
  if (hosts.size) $("domains").value = [...hosts].join("\n");
  else alert("未能从种子中提取到域名或 IP，请检查输入");
});

// ---------- 开始 / 放弃并重开 ----------
$("start").addEventListener("click", async () => {
  const seeds = $("seeds").value.split(/\r?\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith("#"));
  // 白名单与后端一致：逗号 / 中文逗号 / 顿号 / 分号 / 换行 / 空白都算分隔符
  const domains = $("domains").value.split(/[,，、;；\s]+/).map((s) => s.trim()).filter(Boolean);
  if (!seeds.length) return alert("请填写授权扫描清单（URL、主机名或 IP 均可）");
  if (!domains.length) return alert("请填写授权域名白名单（安全约束，未填拒绝运行）");
  // 勾了自动登录却没填账号密码：提前拦住，否则白跑一轮未登录的扫描
  if ($("login_enabled").checked && (!$("login_user").value.trim() || !$("login_pass").value)) {
    return alert("已勾选自动登录，但账号或密码为空。\n\n请填写账号密码，或取消勾选「自动登录」。");
  }

  // 运行中点击 = 放弃当前任务，按现在的模式/参数立刻重开（模式选错的主路径）
  const busy = isActive(currentStatus);
  if (busy) {
    const ok = confirm(
      "当前任务正在运行（" + statusText(currentStatus) + "）。\n\n" +
      "继续将【放弃】它，并按现在的选择立即开始新任务：\n" +
      "  模式：" + (currentMode === "download" ? "仅下载" : "审计") + "\n\n" +
      "被放弃的任务在后台自行收尾，已抓到的数据与报告保留在 reports-ui/<任务号>/。\n\n确定重开吗？"
    );
    if (!ok) return;
  }

  const body = {
    seeds: seeds.join("\n"),
    domains: domains.join(","),
    depth: parseInt($("depth").value, 10),
    concurrency: parseInt($("concurrency").value, 10),
    qps: parseFloat($("qps").value),
    llm: $("llm").checked,
    audit_json: $("audit_json").checked,
    proxy: $("proxy").checked,
    verify_tls: $("verify_tls").checked,
    offline: $("offline").checked,
    save_files: $("save_files").checked && currentMode === "audit",
    render_mode: $("render_mode").value,
    mode: currentMode,
    out_dir: $("out_dir").value.trim(),
    // 自动登录：密码只随本次请求发一次，后端不落盘、不进日志
    login_enabled: $("login_enabled").checked,
    login_user: $("login_user").value.trim(),
    login_pass: $("login_pass").value,
    login_url: $("login_url").value.trim(),
    force: busy,          // 给后端顺手兜底：即使复位接口没走到也能抢占
  };
  startedAt = Date.now();
  cancelSince = 0;
  switchTab("progress");
  setStatus(busy ? "正在放弃旧任务并启动新任务…" : "正在启动…");
  try {
    const res = await fetchJSON("/api/scan", { method: "POST", body });
    if (res.error) {
      setStatus(res.error, true);
      updateControls(currentStatus);
      return;
    }
    currentScanId = res.scan_id || "";
    resetResultViews();
    ensurePolling();
    liveSaveFiles = currentMode === "download" || $("save_files").checked;
    syncFileVisibility();
    // 自动补协议、以及"种子落在白名单外会被跳过"这类信息，后端会一并回传
    if (res.notice) setTimeout(() => alert(res.notice), 100);
  } catch (e) {
    setStatus("启动失败：" + e, true);
    updateControls(currentStatus);
  }
});

// ---------- 暂停 / 继续 ----------
$("pause").addEventListener("click", async () => {
  const target = currentStatus === "paused" ? "/api/scan/resume" : "/api/scan/pause";
  try {
    await fetchJSON(target, { method: "POST" });
    poll();
  } catch (e) {
    setStatus("操作失败：" + e, true);
  }
});

// ---------- 运行时应用配置（并发 / 深度） ----------
$("apply-config").addEventListener("click", async () => {
  const body = {
    concurrency: parseInt($("live-concurrency").value, 10),
    depth: parseInt($("live-depth").value, 10),
  };
  try {
    const res = await fetchJSON("/api/scan/config", { method: "POST", body });
    if (res.error) setStatus(res.error, true);
    else setStatus("已应用：并发 " + res.concurrency + "，深度 " + res.max_depth);
    poll();
  } catch (e) {
    setStatus("应用失败：" + e, true);
  }
});

// ---------- 取消：立即中断，已抓到的结果保留 ----------
$("cancel").addEventListener("click", async () => {
  try {
    const res = await fetchJSON("/api/scan/cancel", { method: "POST" });
    if (res.error) { setStatus(res.error, true); return; }
    cancelSince = Date.now();
    setStatus("正在取消…（即刻中断在飞请求，已抓到的结果保留）");
    updateControls("cancelling");
    ensurePolling();
  } catch (e) {
    setStatus("取消失败：" + e, true);
  }
});

// ---------- 强制复位：不等收尾，立刻解除占用可重开 ----------
$("reset").addEventListener("click", async () => {
  const ok = confirm(
    "强制复位：立即解除任务占用，不再等待后台收尾。\n" +
    "被放弃的任务会自行把产物写到 reports-ui/<任务号>/。\n\n确定吗？"
  );
  if (!ok) return;
  try {
    const res = await fetchJSON("/api/scan/abandon", { method: "POST" });
    if (res.error) { setStatus(res.error, true); return; }
    currentStatus = "idle";
    currentScanId = "";
    cancelSince = 0;
    resetResultViews();
    updateControls("idle");
    setStatus("已强制复位：确认模式与参数后即可开始新任务");
    ensurePolling();
  } catch (e) {
    setStatus("复位失败：" + e, true);
  }
});

// ---------- 轮询进度 ----------
async function poll() {
  try {
    const s = await fetchJSON("/api/scan/status");
    lastStatus = s;
    currentStatus = s.status;
    $("m-nodes").textContent = s.total_nodes ?? 0;
    $("m-discovered").textContent = `${s.discovered ?? 0}/${s.pending ?? 0}`;
    $("m-kinds").textContent = `${s.html ?? 0}/${s.js ?? 0}/${s.json ?? 0}`;
    $("m-downloaded").textContent = s.downloaded ?? 0;
    $("m-findings").textContent = s.findings ?? 0;
    $("m-endpoints").textContent = s.endpoints ?? 0;
    $("m-paths").textContent = s.paths ?? 0;
    $("m-llm").textContent = `${s.llm_calls ?? 0}${s.llm_failures ? "/" + s.llm_failures : ""}`;
    $("m-conc").textContent = `${s.concurrency ?? "-"}/${s.max_depth ?? "-"}`;
    $("m-skip").textContent = `${s.skipped_scope ?? 0}/${s.skipped_dup ?? 0}/${s.skipped_budget ?? 0}`;
    if (startedAt) $("m-elapsed").textContent = Math.floor((Date.now() - startedAt) / 1000) + "s";

    // 进度条
    const pct = clamp(s.progress ?? 0, 0, 100);
    $("progress-fill").style.width = pct + "%";
    $("progress-text").textContent =
      `${pct}% · 完成 ${s.total_nodes ?? 0} / 排队 ${s.pending ?? 0} / 发现 ${s.discovered ?? 0}`;

    // 运行中同步当前并发/深度到输入框（输入框聚焦时不覆盖，避免打断用户输入）
    if (s.concurrency != null) syncInput($("live-concurrency"), s.concurrency);
    if (s.max_depth != null) syncInput($("live-depth"), s.max_depth);

    if (s.logs) {
      const log = $("log");
      log.textContent = s.logs.join("\n");
      log.scrollTop = log.scrollHeight;
    }
    // 选项卡计数：发现/接口/节点 实时显示条数
    setTabCount("findings", s.findings ?? 0);
    setTabCount("endpoints", s.endpoints ?? 0);
    setTabCount("nodes", s.total_nodes ?? 0);
    if (s.mode === "download") setTabCount("files", s.downloaded ?? 0);

    // 换任务了（取消/复位后重开）：清空结果区与计时，避免上一个任务的数据串进来
    if (s.scan_id !== currentScanId) {
      currentScanId = s.scan_id || "";
      if (s.scan_id) {
        startedAt = Date.now();
        resetResultViews();
      }
    }
    // 导出可用性：只要抓到过节点、发现过路径或探过接口，就允许导出。
    // 不要求任务结束——运行中导出的是「当前已有」的快照，用完可以再导一次。
    // 必须排在 resetResultViews() 之后：首次轮询时扫描号从空变成旧任务号会触发复位，
    // 复位会把三条导出条全部禁用；若先设置再复位，刚点亮的按钮会被一起擦掉，
    // 表现为「任务早已跑完、刷新页面后导出按钮仍是灰的」。
    syncExportRows(s);
    // 历史结果提示：结果来自磁盘上的旧任务时，明确告诉用户这批数不是本次跑出来的
    syncRestoreBanner(s);
    liveMode = s.mode || liveMode;
    liveSaveFiles = s.mode === "download" || !!s.save_files;
    // 恢复的历史结果是审计跑出来的，而界面默认停在「仅下载」：不把模式对上的话，
    // 发现/接口两个 tab 是 display:none，数据明明在库里，用户却找不到入口。
    // 每个来源只对齐一次，之后用户手选什么就是什么，不会被轮询反复改回来。
    if (s.restored && s.mode && restoredModeApplied !== (s.restored_from || "disk")) {
      restoredModeApplied = s.restored_from || "disk";
      if (s.mode !== currentMode) applyMode(s.mode);
    }
    syncFileVisibility();

    // 动态结果：运行中（含暂停/取消中）每 2s 渐进刷新结果表，
    // 完成后强制再全量刷新一次，杜绝"只有任务结束才有内容"。
    const active = isActive(s.status);
    const terminal = s.status === "done" || s.status === "error" || s.status === "cancelled";
    if (active || terminal) {
      const now = Date.now();
      if (terminal || now - lastLiveLoad >= 2000) {
        lastLiveLoad = now;
        await loadResults();
      }
    }

    updateControls(s.status);
    let text = statusText(s.status);
    if (s.status === "cancelling") {
      if (!cancelSince) cancelSince = Date.now();
      const secs = Math.floor((Date.now() - cancelSince) / 1000);
      if (secs >= 5) text = `取消中（已 ${secs}s）：仍在收尾，可直接点「强制复位」立刻解除占用`;
    } else {
      cancelSince = 0;
    }
    if (active && liveMode && liveMode !== currentMode) {
      text += `　·　本任务=${liveMode === "download" ? "仅下载" : "审计"}` +
              `，已选=${currentMode === "download" ? "仅下载" : "审计"}（点「放弃并重开」生效）`;
    }
    setStatus(text);
    if (terminal) {
      clearInterval(pollTimer);
      pollTimer = null;
      // 只在「发现」tab 真的可见时才自动跳过去：下载模式、以及恢复态下前几帧
      // .audit-only 还没解开时，硬切会把正在显示的进度页顶掉，页面看起来像空白。
      if (s.status === "done" && tabVisible("findings")) switchTab("findings");
    }
  } catch (e) {
    console.error(e);
  }
}

function statusText(s) {
  const map = {
    idle: "空闲", running: "扫描中…", paused: "已暂停", done: "完成",
    error: "出错", cancelled: "已取消", cancelling: "取消中…", abandoned: "已放弃",
  };
  if (s === "running") return liveMode === "download" ? "下载中…" : "扫描中…";
  return map[s] || s;
}

function syncInput(el, val) {
  if (document.activeElement !== el) el.value = val;
}

function clamp(v, lo, hi) {
  return Math.min(hi, Math.max(lo, Number(v) || 0));
}

// ---------- 加载结果 ----------
async function loadResults() {
  try {
    const [f, e, n] = await Promise.all([
      fetchJSON("/api/scan/findings"),
      fetchJSON("/api/scan/endpoints"),
      fetchJSON("/api/scan/urls"),
    ]);
    renderFindings(f.findings || []);
    renderEndpoints(e.endpoints || []);
    renderNodes(n.urls || []);
    // 「文件」页在两种情况下都有内容：仅下载模式，以及审计模式勾了「同时保存前端代码」。
    // 原判断只看 currentMode，审计+保存时文件页明明有落盘源码却一直显示「暂无文件」。
    if (currentMode === "download" || liveSaveFiles) {
      const fl = await fetchJSON("/api/scan/files");
      $("files-dir").textContent = fl.dir ? "输出目录：" + fl.dir : "";
      renderFiles(fl.files || []);
    }
  } catch (e) {
    console.error(e);
  }
}

function renderFiles(rows) {
  const tb = $("tb-files");
  if (!rows.length) { tb.innerHTML = '<tr><td colspan="2" class="empty">暂无文件</td></tr>'; return; }
  const sorted = rows.slice().sort((a, b) => b.size - a.size);
  tb.innerHTML = sorted.map((r) =>
    `<tr><td>${esc(r.path)}</td><td>${fmtSize(r.size)}</td></tr>`
  ).join("");
}

function fmtSize(n) {
  n = Number(n) || 0;
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / 1024 / 1024).toFixed(2) + " MB";
}

function renderFindings(rows) {
  const tb = $("tb-findings");
  if (!rows.length) { tb.innerHTML = '<tr><td colspan="6" class="empty">无发现</td></tr>'; return; }
  tb.innerHTML = rows.map((r) => {
    const sev = (r.severity || "medium").toLowerCase();
    return `<tr><td><span class="sev ${sev}">${sev}</span></td>
      <td>${esc(r.ftype)}</td><td>${esc(trunc(r.value, 80))}</td>
      <td>${esc(trunc(r.source_url, 70))}</td>
      <td>${r.confidence}</td><td>${esc(trunc(r.reason, 50))}</td></tr>`;
  }).join("");
}

function renderEndpoints(rows) {
  const tb = $("tb-endpoints");
  if (!rows.length) { tb.innerHTML = '<tr><td colspan="5" class="empty">无接口</td></tr>'; return; }
  // 按 url 聚合各方法状态；同时预建 url→cors 映射，避免 O(n²) 查找
  const byUrl = {};
  const corsMap = {};
  for (const r of rows) {
    (byUrl[r.url] = byUrl[r.url] || {})[(r.method || "").toUpperCase()] = r.status;
    if (r.cors) corsMap[r.url] = r.cors;
  }
  tb.innerHTML = Object.entries(byUrl).map(([url, m]) =>
    `<tr><td>${esc(trunc(url, 90))}</td>
     <td>${cell(m.GET)}</td><td>${cell(m.OPTIONS)}</td><td>${cell(m.POST)}</td>
     <td>${esc(trunc(corsMap[url] || "", 30))}</td></tr>`
  ).join("");
}
function cell(v) {
  if (v === undefined || v === null) return '<span class="muted">-</span>';
  const c = v >= 200 && v < 300 ? "s2" : v === 404 ? "" : v >= 500 ? "s5" : "s4";
  return `<span class="stat ${c}">${v}</span>`;
}

function renderNodes(rows) {
  const tb = $("tb-nodes");
  if (!rows.length) { tb.innerHTML = '<tr><td colspan="5" class="empty">无节点</td></tr>'; return; }
  tb.innerHTML = rows.map((r) =>
    `<tr><td>${esc(trunc(r.url, 90))}</td><td>${r.status}</td>
     <td>${esc(r.kind)}</td><td>${r.size}</td><td>${r.depth}</td></tr>`
  ).join("");
}

// ---------- 下载 ----------
function dl(fmt) { window.location.href = "/api/scan/report?format=" + fmt; }

// 路径清单导出：scope=all/node/api/source/page/asset，fmt=txt/csv/json
function dlScope(scope, fmt) {
  window.location.href = "/api/scan/export?scope=" + encodeURIComponent(scope) +
    "&format=" + encodeURIComponent(fmt);
}

// 进度页导出条：范围取下拉框，格式取按钮
function dlEndpoints(fmt) {
  dlScope($("export-scope").value, fmt);
}
function dlFiles(fmt) {
  window.location.href = "/api/scan/files/export?format=" + encodeURIComponent(fmt);
}

// 打包下载落盘的前端代码：解压即可对着源码复核 / 跑 AST 与污点分析
function dlZip() {
  window.location.href = "/api/scan/files/zip";
}

// ---------- 工具 ----------
async function fetchJSON(url, opts) {
  const init = { method: "GET", headers: { "Accept": "application/json" } };
  if (opts && opts.method) init.method = opts.method;
  if (opts && opts.body) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const r = await fetch(url, init);
  let data;
  try { data = await r.json(); } catch { data = {}; }
  if (!r.ok && !data.error) data.error = "HTTP " + r.status;
  return data;
}
function updateControls(status) {
  const active = isActive(status);
  const sbtn = $("start");
  // 永远可点：运行中点击即"放弃当前任务并按现在的选择重开"
  sbtn.disabled = false;
  sbtn.textContent = active ? "放弃并重开" : (currentMode === "download" ? "开始下载" : "开始扫描");
  sbtn.classList.toggle("primary", !active);
  sbtn.title = active ? "放弃当前任务，按左侧模式/参数立刻重开" : "按左侧参数开始任务";
  $("cancel").style.display = (status === "running" || status === "paused") ? "" : "none";
  $("reset").style.display = active ? "" : "none";
  const pbtn = $("pause");
  const showPause = status === "running" || status === "paused";
  pbtn.style.display = showPause ? "" : "none";
  if (status === "paused") {
    pbtn.textContent = "继续";
    pbtn.classList.add("paused");
  } else {
    pbtn.textContent = "暂停";
    pbtn.classList.remove("paused");
  }
  $("apply-config").disabled = !(status === "running" || status === "paused");
  if (!active) startedAt = null;
}

// 复位后前端自己的轮询可能已经停了，这里确保它继续跑
function ensurePolling() {
  if (!pollTimer) pollTimer = setInterval(poll, 1000);
  poll();
}

// 换任务时清空结果区、日志与进度条，杜绝新旧任务数据混在一起
function resetResultViews() {
  lastLiveLoad = 0;
  renderFindings([]);
  renderEndpoints([]);
  renderNodes([]);
  renderFiles([]);
  $("files-dir").textContent = "";
  $("log").textContent = "";
  $("progress-fill").style.width = "0%";
  $("progress-text").textContent = "0% · 完成 0 / 排队 0 / 发现 0";
  ["findings", "endpoints", "nodes", "files"].forEach((n) => setTabCount(n, 0));
  syncExportRows({ paths: 0, endpoints: 0, total_nodes: 0 });
  // 新任务开跑：上一次的历史结果提示与错误都不该留在界面上
  restoreDismissed = false;
  restoreMsg = "";
  restoreMsgErr = false;
  // 恢复态模式对齐是一次性动作：新任务起来后必须允许下一批历史结果重新对齐
  restoredModeApplied = "";
  $("restore-banner").style.display = "none";
}

// 三个页面各有一条导出条，各自按「本页到底有没有数据」决定按钮能不能点：
// - 进度页（#export-row）：六种范围任选，只要有任何一类数据即可用；
// - 接口页（#endpoint-export-row）：只导 api 视图，没有接口探测结果就禁用，
//   否则点了会拿到一个空文件，用户以为导出来了其实一条没有；
// - 节点页（#node-export-row）：只导真正抓过的节点，total_nodes 为 0 时禁用。
function syncExportRows(s) {
  const paths = s.paths ?? 0;
  const endpoints = s.endpoints ?? 0;
  const nodes = s.total_nodes ?? 0;
  // 历史结果后缀：原句一字不改，只在末尾追加一句来源说明，避免用户把旧数据当本次跑出来的
  const suffix = s.restored ? "（历史结果，非本次运行）" : "";
  const setEnabled = (sel, on) => {
    document.querySelectorAll(sel + " button:not([data-always])").forEach((b) => { b.disabled = !on; });
  };
  setEnabled("#export-row", paths > 0 || endpoints > 0 || nodes > 0);
  setEnabled("#endpoint-export-row", endpoints > 0);
  setEnabled("#node-export-row", nodes > 0);

  const hint = $("export-hint");
  if (hint) {
    hint.textContent = (paths > 0 || endpoints > 0 || nodes > 0)
      ? `可导出：候选路径 ${paths} 条 / 接口 ${endpoints} 个 / 已抓节点 ${nodes} 个`
        + "；TXT 每行一个 URL，可直接喂给 nuclei / ffuf / Burp" + suffix
      : "运行中即可导出当前已有结果；TXT 每行一个 URL，可直接喂给 nuclei / ffuf / Burp" + suffix;
  }
  const ehint = $("endpoint-export-hint");
  if (ehint) {
    ehint.textContent = endpoints > 0
      ? `本页可导出接口 ${endpoints} 条（METHOD 探测结果，CSV 带 GET/OPTIONS/POST 状态码与 CORS）` + suffix
      : "还没有接口探测结果（下载模式不探接口），跑一次审计后即可导出" + suffix;
  }
  const nhint = $("node-export-hint");
  if (nhint) {
    nhint.textContent = nodes > 0
      ? `本页可导出节点 ${nodes} 条（真正抓过的 URL，含抓取失败）；CSV 带状态码、响应大小与深度` + suffix
      : "还没有抓取节点，跑一次任务后即可导出（下载模式与审计模式都会产生节点）" + suffix;
  }
}

// ---------- 历史结果提示条（进程重启 / 任务重开后从磁盘恢复的数据） ----------
// 恢复出来的结果和本次运行的结果长得一模一样，导出按钮也是亮的，用户分不清这批数是什么时候的。
// 所以只要 status.restored 为真，就在进度页顶部挂一条说明，并给一个「重新载入磁盘结果」的入口。
function syncRestoreBanner(s) {
  const banner = $("restore-banner");
  const text = $("restore-banner-text");
  if (!banner || !text) return;
  // 重载的失败原因 / 成功回执优先级最高：这时不管 status 怎么说都要让用户看到
  if (restoreMsg) {
    text.textContent = restoreMsg;
    text.style.color = restoreMsgErr ? "var(--err)" : "var(--ok)";
    banner.style.display = "";
    return;
  }
  if (!s || !s.restored || restoreDismissed) {
    banner.style.display = "none";
    return;
  }
  const from = s.restored_from ? String(s.restored_from) : "磁盘上的历史任务";
  text.style.color = "";
  text.textContent = "当前结果为磁盘上的历史数据（来源：" + from
    + "），可直接导出；开始新任务会替换这些视图";
  banner.style.display = "";
}

// 「知道了」：只藏起提示条，不动数据——导出按钮保持可用
function dismissRestoreBanner() {
  restoreDismissed = true;
  restoreMsg = "";
  restoreMsgErr = false;
  $("restore-banner").style.display = "none";
}

// 「重新载入磁盘结果」：让后端重新扫一遍磁盘库与 full.json 再灌进内存。
// 失败不弹 alert（弹窗会挡住正在轮询的页面），直接把原因写在提示条里。
async function reloadFromDisk() {
  const text = $("restore-banner-text");
  restoreMsg = "";
  restoreMsgErr = false;
  $("restore-banner").style.display = "";
  text.style.color = "";
  text.textContent = RESTORE_LOADING;

  let res = null;
  try {
    res = await fetchJSON("/api/scan/restore", { method: "POST" });
  } catch (e) {
    restoreMsg = "重新载入磁盘结果失败：" + e;
    restoreMsgErr = true;
    syncRestoreBanner(lastStatus);
    return;
  }
  if (!res || res.error) {
    restoreMsg = "重新载入磁盘结果失败：" + ((res && res.error) || "接口没有返回结果");
    restoreMsgErr = true;
    syncRestoreBanner(lastStatus);
    return;
  }

  restoreDismissed = false;
  // 刷新一次视图：导出条、三条 hint、提示条都由 poll 重算
  await poll();
  // 后端没在 status 里标 restored（或这轮状态没拉下来）时，提示条还停在「正在…」上：
  // 至少把这次载入的条数回执出来，别让用户以为点了没反应
  const banner = $("restore-banner");
  if (banner.style.display === "none" || $("restore-banner-text").textContent === RESTORE_LOADING) {
    restoreMsg = "已从磁盘载入：候选路径 " + (res.paths ?? 0) + " 条 / 接口 " + (res.endpoints ?? 0)
      + " 个 / 已抓节点 " + (res.urls ?? 0) + " 个 / 发现 " + (res.findings ?? 0)
      + " 条（来源：" + (res.from || "磁盘") + "），可直接导出";
    restoreMsgErr = false;
    syncRestoreBanner(lastStatus);
  }
}

function setStatus(text, isError) {
  const el = $("m-status");
  el.textContent = text;
  el.style.color = isError ? "var(--err)" : "var(--text)";
}
function switchTab(name) {
  document.querySelector(`.tab[data-tab="${name}"]`).click();
}
// tab 是否真的能被用户点到：元素自身及其祖先都没有 display:none。
// 直接用 offsetParent 判断，不依赖样式表里是哪条规则把它藏起来的。
function tabVisible(name) {
  const t = document.querySelector(`.tab[data-tab="${name}"]`);
  return !!(t && t.offsetParent !== null);
}
const TAB_LABELS = { progress: "进度", findings: "发现", endpoints: "接口", nodes: "节点", files: "文件" };
function setTabCount(name, n) {
  const t = document.querySelector(`.tab[data-tab="${name}"]`);
  if (!t) return;
  const label = TAB_LABELS[name] || name;
  t.textContent = n > 0 ? `${label} (${n})` : label;
}
function esc(s) { return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
function trunc(s, n) { s = String(s ?? ""); return s.length > n ? s.slice(0, n) + "…" : s; }

init();
