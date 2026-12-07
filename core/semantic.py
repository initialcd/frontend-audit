"""语义确认层：调用 Node 侧 AST 引擎，判断每条正则命中的语义上下文。

为什么非要跨进程：
Python 侧没有能解析 ES2020+ 的解析器。esprima-python 停在 ES2017，在 898KB
的压缩 vendor 上直接抛错；pyjsparser / tree_sitter 也不覆盖可选链与类字段。
Node 侧 @babel/parser 在同一批真实样本上实测 329 个文件 100% 成功、单文件
p95 0.67ms，总耗时 445ms——相比网络抓取的量级可以忽略。

降级策略是硬约束：
引擎不可用、启动失败、超时、返回畸形数据，一律返回 None，由上游保留原判定。
语义确认只能加强或削弱证据，绝不能因为解析器没看懂就让一条真凭证消失。
"""
from __future__ import annotations

import asyncio
import json
import logging
import shutil
from pathlib import Path

logger = logging.getLogger(__name__)

ENGINE_DIR = Path(__file__).resolve().parent.parent / "engine"
SCRIPT_NAME = "ast_scan.js"


class SemanticEngine:
    """常驻 Node 子进程 + JSON 行协议。

    长连接而非每次 spawn：单次 node 启动约 40-60ms，一个千级文件的站点会因此
    多花一分钟；常驻进程把这项开销摊成一次。
    """

    def __init__(self, timeout: float = 15.0, breaker_threshold: int = 3,
                 engine_dir: Path | None = None):
        self.timeout = timeout
        self.breaker_threshold = breaker_threshold
        self.engine_dir = engine_dir or ENGINE_DIR
        self._proc: asyncio.subprocess.Process | None = None
        self._lock = asyncio.Lock()
        self._failures = 0
        self._disabled = False
        self._seq = 0
        self._node = shutil.which("node") or ""
        self.calls = 0
        self.failures = 0
        self.dropped = 0
        self.boosted = 0

    # ---------- 可用性 ----------
    def available(self) -> bool:
        if self._disabled or not self._node:
            return False
        if not (self.engine_dir / SCRIPT_NAME).exists():
            return False
        return (self.engine_dir / "node_modules" / "@babel" / "parser").exists()

    def status(self) -> str:
        if self._disabled:
            return f"已熔断（连续失败 {self._failures} 次）"
        if not self._node:
            return "不可用：未找到 node"
        if not (self.engine_dir / SCRIPT_NAME).exists():
            return f"不可用：缺少 {self.engine_dir / SCRIPT_NAME}"
        if not (self.engine_dir / "node_modules" / "@babel" / "parser").exists():
            return "不可用：engine 依赖未安装（在该目录执行 npm install）"
        return "就绪"

    # ---------- 进程管理 ----------
    async def _ensure(self) -> bool:
        if self._proc is not None and self._proc.returncode is None:
            return True
        try:
            self._proc = await asyncio.create_subprocess_exec(
                self._node, str(self.engine_dir / SCRIPT_NAME),
                cwd=str(self.engine_dir),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning("语义引擎启动失败：%s", exc)
            self._proc = None
            return False

    async def _send(self, payload: dict) -> dict | None:
        if not await self._ensure():
            return None
        assert self._proc and self._proc.stdin and self._proc.stdout
        line = json.dumps(payload, ensure_ascii=False) + "\n"
        try:
            self._proc.stdin.write(line.encode("utf-8"))
            await self._proc.stdin.drain()
            raw = await asyncio.wait_for(self._proc.stdout.readline(), timeout=self.timeout)
        except asyncio.TimeoutError:
            logger.warning("语义引擎超时（%.1fs），本轮熔断", self.timeout)
            await self._kill()
            return None
        except Exception as exc:  # noqa: BLE001
            logger.warning("语义引擎通信失败：%s", exc)
            await self._kill()
            return None
        if not raw:
            logger.warning("语义引擎提前退出")
            await self._kill()
            return None
        try:
            return json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            logger.warning("语义引擎返回非 JSON：%r", raw[:120])
            await self._kill()
            return None

    async def _kill(self) -> None:
        proc, self._proc = self._proc, None
        if proc and proc.returncode is None:
            try:
                proc.kill()
                await proc.wait()
            except Exception:  # noqa: BLE001
                pass

    def _note_failure(self) -> None:
        self.failures += 1
        self._failures += 1
        if self._failures >= self.breaker_threshold:
            self._disabled = True
            logger.warning("语义引擎连续失败 %d 次，本次扫描改回纯正则判定", self._failures)

    # ---------- 主接口 ----------
    async def confirm(self, url: str, code: str, hits: list[dict]) -> dict[str, dict] | None:
        """对一组命中做语义确认。

        hits: [{"value": "3.29.1", "line": 12}, ...]
        返回: {value: verdict}，verdict 含 risk/score/suggest/assign/note。
        任何异常路径都返回 None，调用方据此保留原判定。
        """
        if not hits or not self.available():
            return None
        async with self._lock:
            self._seq += 1
            payload = {"id": str(self._seq), "url": url, "code": code, "hits": hits}
            res = await self._send(payload)
        self.calls += 1
        if not res or not res.get("ok"):
            self._note_failure()
            return None
        self._failures = 0
        verdicts = res.get("verdicts") or []
        out: dict[str, dict] = {}
        for v in verdicts:
            value = str(v.get("value", ""))
            if not value:
                continue
            out.setdefault(value, v)
            if v.get("suggest") == "drop":
                self.dropped += 1
            elif v.get("suggest") == "boost":
                self.boosted += 1
        return out

    async def close(self) -> None:
        await self._kill()
