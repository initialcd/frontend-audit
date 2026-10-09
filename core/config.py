"""配置加载与校验（pydantic 模型 + YAML + 环境变量覆盖）。"""
from __future__ import annotations

import os
from pathlib import Path

import yaml
from pydantic import BaseModel, Field


class DeepSeekConfig(BaseModel):
    api_key: str = ""
    base_url: str = "https://api.deepseek.com"
    model: str = "deepseek-chat"
    temperature: float = 0.0
    max_tokens: int = 4096


class ScanConfig(BaseModel):
    concurrency: int = 20
    per_domain_qps: float = 5.0
    qps_jitter: float = 0.2            # 每域限速抖动比例：把固定间隔打散成 ±jitter，降低被 WAF 按节奏识别的概率
    timeout: float = 15.0
    retries: int = 2
    max_depth: int = 5
    max_nodes_per_domain: int = 2000
    max_total_nodes: int = 10000
    max_method_probes: int = 3000
    max_body_kb: int = 51200           # 响应体硬上限：仅超过该大小才丢弃（默认 50MB，保护内存）
    chunk_scan_kb: int = 2048          # 大文本分段扫描块大小（KB，按字符近似，超过则分块 prefilter）
    snippet_context: int = 100
    llm_snippet_cap: int = 12000
    llm_enabled: bool = True
    audit_json: bool = False           # 是否对 JSON 内容也送 LLM 审计（默认关，省 token）
    offline: bool = False              # 离线模式：不调 LLM、不走代理、渲染时阻断白名单外的一切请求
    llm_full_audit: bool = False       # 全量片段送 LLM 开关：对无正则命中但可能有语义漏洞的 JS 也送全文片段
    llm_full_audit_domains: list[str] = Field(
        default_factory=list          # 特定域名白名单：命中这些域名时全量片段送 LLM
    )
    verify_tls: bool = True
    render_enabled: bool = True         # 启用 Playwright 渲染
    render_mode: str = "hybrid"         # off=纯httpx / hybrid=仅SPA空壳启用 / full=全部HTML启用增强渲染
    render_max_clicks: int = 30         # 渲染时最多点击多少个元素触发懒加载
    render_capture: str = "all"         # 渲染期 CDP 收集范围：all=页面+接口+脚本（抓全）/ js=只收脚本
    cookie: str = ""                    # 登录态 Cookie 头：自动登录成功后由程序写入，一般不用手填
    extra_headers: dict[str, str] = Field(
        default_factory=dict            # 附加请求头（如自定义 Token），会覆盖同名默认头
    )
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
    allowed_content_types: list[str] = Field(
        default_factory=lambda: [
            "text/html",
            "application/xhtml+xml",
            "application/javascript",
            "text/javascript",
            "application/x-javascript",
            "text/ecmascript",
            "application/json",
            "text/json",
            "text/plain",
            "application/octet-stream",
        ]
    )
    excluded_extensions: list[str] = Field(
        default_factory=lambda: [
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
            ".woff", ".woff2", ".ttf", ".eot", ".otf",
            ".mp4", ".mp3", ".webm", ".zip", ".gz", ".tar",
            ".pdf", ".doc", ".xls",
        ]
    )


class ScopeConfig(BaseModel):
    domains: list[str] = Field(default_factory=list)
    allow_subdomains: bool = True


class ProxyConfig(BaseModel):
    enabled: bool = False
    mode: str = "local"  # local | api
    local_url: str = "http://127.0.0.1:8080"
    api_url: str = ""
    api_key: str = ""
    refresh_seconds: int = 300


class MethodsConfig(BaseModel):
    probe: list[str] = Field(default_factory=lambda: ["OPTIONS", "POST"])
    dangerous_patterns: list[str] = Field(
        default_factory=lambda: [
            "delete", "remove", "upload", "pay", "order",
            "reset", "transfer", "logout", "deactivate",
        ]
    )


class StorageConfig(BaseModel):
    db_path: str = "state.db"
    output_dir: str = "reports"


class LoginConfig(BaseModel):
    """可选自动登录：勾选后用账号密码登录一次，会话注入抓取与渲染链路。

    默认全空且 enabled=False，即"不登录"，与改动前行为完全一致。
    用户只需在界面填账号密码：登录接口、字段名、CSRF token 都会自动识别。
    """

    enabled: bool = False
    url: str = ""                # 登录接口/登录页；留空则用第一个种子并自动识别
    username: str = ""
    password: str = ""
    user_field: str = ""         # 留空则从登录页表单自动推断
    pass_field: str = ""
    method: str = "form"         # form=表单提交 / json=JSON 提交
    csrf: bool = True            # 自动提取并携带 CSRF / 隐藏 token
    extra_fields: dict[str, str] = Field(default_factory=dict)


class Config(BaseModel):
    deepseek: DeepSeekConfig = Field(default_factory=DeepSeekConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    proxy: ProxyConfig = Field(default_factory=ProxyConfig)
    methods: MethodsConfig = Field(default_factory=MethodsConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    login: LoginConfig = Field(default_factory=LoginConfig)

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        path = Path(path)
        data: dict = {}
        if path.exists():
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        cfg = cls.model_validate(data)
        env_key = os.environ.get("DEEPSEEK_API_KEY")
        if env_key:
            cfg.deepseek.api_key = env_key
        return cfg

    def resolve_api_key(self) -> str:
        return self.deepseek.api_key or os.environ.get("DEEPSEEK_API_KEY", "")

    @property
    def api_base(self) -> str:
        base = self.deepseek.base_url.rstrip("/")
        if base.endswith("/v1"):
            return base
        return f"{base}/v1"
