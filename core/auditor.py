"""DeepSeek 审计客户端：JSON 结构化输出 + 容错解析 + 重试。"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path

import httpx
from pydantic import BaseModel, Field

from core.config import Config

logger = logging.getLogger(__name__)


class Finding(BaseModel):
    type: str = "other"
    severity: str = "medium"
    value: str = ""
    context: str = ""
    confidence: float = 0.5
    reason: str = ""
    # 新增：CMS/源码相关扩展字段（LLM 审计结果可能返回这些）
    source_file: str = ""  # 源文件 URL
    cms_type: str = ""     # CMS 类型（drupal/wordpress/joomla 等）


class Endpoint(BaseModel):
    path: str
    method: str = "GET"
    params: list[str] = Field(default_factory=list)
    confidence: float = 0.5
    note: str = ""


class AuditResult(BaseModel):
    findings: list[Finding] = Field(default_factory=list)
    endpoints: list[Endpoint] = Field(default_factory=list)


def _coerce(data: dict) -> AuditResult:
    """逐条容错：单条不合法只丢弃该条，不让整个结果作废。"""
    findings: list[Finding] = []
    for item in data.get("findings") or []:
        try:
            findings.append(Finding.model_validate(item))
        except Exception:  # noqa: BLE001
            continue
    endpoints: list[Endpoint] = []
    for item in data.get("endpoints") or []:
        if isinstance(item, str):
            item = {"path": item}
        try:
            endpoints.append(Endpoint.model_validate(item))
        except Exception:  # noqa: BLE001
            continue
    return AuditResult(findings=findings, endpoints=endpoints)


class Auditor:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.api_key = cfg.resolve_api_key()
        self._prompt = self._load_prompt()

    def _load_prompt(self) -> str:
        path = Path(__file__).resolve().parent.parent / "prompts" / "audit.md"
        if path.exists():
            return path.read_text(encoding="utf-8")
        return "你是一名前端安全审计专家。"

    def available(self) -> bool:
        return bool(self.api_key)

    def _url(self) -> str:
        return f"{self.cfg.api_base}/chat/completions"

    async def audit(self, url: str, snippets: str) -> AuditResult | None:
        if not snippets.strip() or not self.api_key:
            return None
        payload = {
            "model": self.cfg.deepseek.model,
            "temperature": self.cfg.deepseek.temperature,
            "max_tokens": self.cfg.deepseek.max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": self._prompt},
                {"role": "user", "content": f"来源文件：{url}\n\n待审计片段：\n{snippets}"},
            ],
        }
        headers = {"Authorization": f"Bearer {self.api_key}"}
        last_error = ""
        for attempt in range(3):
            try:
                async with httpx.AsyncClient(timeout=120) as client:
                    resp = await client.post(self._url(), json=payload, headers=headers)
                if resp.status_code == 429:
                    await asyncio.sleep(min(10 * (attempt + 1), 30))
                    continue
                if resp.status_code >= 500:
                    await asyncio.sleep(3)
                    continue
                if resp.status_code != 200:
                    last_error = f"HTTP {resp.status_code}: {resp.text[:200]}"
                    if resp.status_code in (400, 404):
                        last_error += "（检查 deepseek.model 与 base_url 是否与你的服务端一致）"
                    break
                data = resp.json()
                choice = (data.get("choices") or [{}])[0]
                message = choice.get("message") or {}
                content = message.get("content") or ""
                reasoning = message.get("reasoning_content") or ""
                raw = _extract_json(content, reasoning)
                if not raw:
                    last_error = (
                        f"未返回含 findings/endpoints 的可解析 JSON"
                        f"（finish_reason={choice.get('finish_reason')}，"
                        f"content {len(content)} 字符，reasoning {len(reasoning)} 字符）"
                    )
                    if choice.get("finish_reason") == "length":
                        last_error += "；输出被截断，可调大 deepseek.max_tokens"
                    elif reasoning and not content:
                        last_error += "；正文为空且思维链里没有审计结构 JSON"
                    break
                return _coerce(json.loads(raw))
            except (httpx.HTTPError, json.JSONDecodeError, KeyError, ValueError) as exc:
                last_error = str(exc)
                await asyncio.sleep(2)
        logger.warning("LLM 审计失败 %s：%s", url, last_error)
        return None


def _strip_fences(content: str) -> str:
    content = content.strip()
    if content.startswith("```"):
        content = re.sub(r"^```(?:json)?\s*", "", content)
        content = re.sub(r"\s*```$", "", content)
    return content


def _extract_json(content: str, reasoning: str = "") -> str:
    """取出模型输出中的 JSON 文本。

    部分服务端/模型（尤其是带思维链的）会先输出 reasoning_content，正文 content
    可能为空或被截断；此时从推理内容里回退提取第一个完整 JSON 对象，避免整条结果作废。

    回退有严格前提：只接受**含 findings 或 endpoints 键**的 JSON 对象。
    模型在思维链里会频繁构造中间 JSON（如 {"analysis": ...}），若不设门槛，
    找到的第一个可解析 JSON 往往是过程数据而非最终结论，会被静默当成
    审计结果，产出空 findings 且不报错。
    """
    for text in (content, reasoning):
        if not text or not text.strip():
            continue
        candidate = _strip_fences(text.strip())
        try:
            data = json.loads(candidate)
            if _is_audit_payload(data):
                return candidate
        except json.JSONDecodeError:
            pass
        start = candidate.find("{")
        while start != -1:
            depth = 0
            for i in range(start, len(candidate)):
                ch = candidate[i]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        block = candidate[start:i + 1]
                        try:
                            data = json.loads(block)
                            if _is_audit_payload(data):
                                return block
                        except json.JSONDecodeError:
                            break
            start = candidate.find("{", start + 1)
    return ""


def _is_audit_payload(data: object) -> bool:
    """判定解析结果是否是审计结论而非思维链中间产物。

    审计结果必须至少含 findings / endpoints 之一。思维链里的中间 JSON
    通常是 {"analysis": ...}、{"step": ...} 这类结构，据此排除。
    """
    if not isinstance(data, dict):
        return False
    return "findings" in data or "endpoints" in data
