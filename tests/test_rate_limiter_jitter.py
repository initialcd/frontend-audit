"""回归保护：RateLimiter 抖动的数学正确性。

缺陷：原实现抖动只缩放本次睡眠量（delay * j），而 _next 仍按固定 interval
推进，导致两个后果——
  1) 负抖动让请求早于 qps 上限发出，等于突破限速；
  2) 连续请求间隔反而被压得更规整，与"打散节律"的目标相反。

修复：抖动作用在 _next 上（下一次可发时刻）。

测量口径：必须用仿真时钟。直接用 asyncio.sleep 测不行——
Windows 事件循环定时器粒度会把 40ms 级 sleep 提前唤醒约 10ms，实测间隔
系统性低于理论下限，那是环境噪声而非限速逻辑缺陷。也不能只替换 sleep 却不
推进时钟，否则 loop.time() 不动，delay 恒为 0，测不到任何东西。
这里用一个"假时钟 + 立即返回的 sleep"组合：sleep 仅记录时长，并把虚拟
时钟按该时长推进，于是 loop.time() 与 sleep 语义自洽。
"""
from __future__ import annotations

import asyncio
import inspect
import random

from core.fetcher import RateLimiter

QPS = 20.0
BASE = 1.0 / QPS


class VirtualClock:
    """把 asyncio 的 time() 与 sleep() 都架到虚拟时钟上的探针。"""

    def __init__(self, start: float = 1_000_000.0):
        self.now = start
        self.slept: list[float] = []

    def time(self) -> float:
        return self.now

    async def sleep(self, d: float):
        self.slept.append(d)
        self.now += d


def measure_logical(jitter: float, n: int = 200):
    """采集限速器连续要求的等待时长（首条为 0，已剔除）。"""
    rl = RateLimiter(QPS, jitter)
    clock = VirtualClock()
    original_time = asyncio.get_running_loop
    original_sleep = asyncio.sleep

    class FakeLoop:
        def time(self):
            return clock.time()

    async def run():
        asyncio.get_running_loop = lambda: FakeLoop()  # type: ignore[assignment]
        asyncio.sleep = clock.sleep  # type: ignore[assignment]
        try:
            for _ in range(n):
                await rl.wait("d.test")
        finally:
            asyncio.get_running_loop = original_time  # type: ignore[assignment]
            asyncio.sleep = original_sleep  # type: ignore[assignment]

    asyncio.run(run())
    # 首次 wait 无 prior 节流，delay=0 不会真正 sleep，不会进 slept
    return clock.slept


def test_measurement_harness_actually_collects():
    """先验证探针本身可靠：无抖动的等待必须贴近 1/qps。

    用相对容差而非相等：虚拟时钟由 sleep 累加推进，浮点累计误差可达 1e-10
    量级，用 abs(x - BASE) < 1e-9 会把测量噪声当成缺陷。
    """
    d = measure_logical(0.0, n=20)
    assert len(d) == 19
    assert all(abs(x - BASE) < 1e-8 for x in d), f"探针输出异常：{d[:5]}"


def test_jitter_scatters_delays():
    d = measure_logical(0.9)
    distinct = len({round(x, 9) for x in d})
    assert distinct > 50, f"抖动下延迟值过于集中（仅 {distinct} 种）"


def test_no_delay_below_floor():
    """每次等待不得低于 (1-jitter)/qps —— 负抖动不得突破限速。"""
    for jitter in (0.0, 0.2, 0.5, 0.9):
        floor = BASE * (1.0 - jitter)
        d = measure_logical(jitter)
        bad = [x for x in d if x < floor - 1e-8]
        assert not bad, f"jitter={jitter} 有 {len(bad)}/{len(d)} 次低于下限 {floor}：{bad[:3]}"


def test_no_delay_above_cap():
    for jitter in (0.2, 0.5, 0.9):
        cap = BASE * (1.0 + jitter)
        d = measure_logical(jitter)
        assert max(d) <= cap + 1e-8, f"jitter={jitter} 最大等待 {max(d)} 超过 {cap}"


def test_mean_matches_qps():
    """抖动为对称分布，长期平均节拍应等于 1/qps（限速不被整体放开）。"""
    for jitter in (0.2, 0.5, 0.9):
        d = measure_logical(jitter, n=3000)
        mean = sum(d) / len(d)
        assert abs(mean - BASE) < BASE * 0.05, f"jitter={jitter} 平均 {mean:.6f} 偏离 {BASE}"


def test_different_domains_are_independent():
    rl = RateLimiter(QPS, 0.0)
    clock = VirtualClock()
    original_loop = asyncio.get_running_loop
    original_sleep = asyncio.sleep

    class FakeLoop:
        def time(self):
            return clock.time()

    async def run():
        asyncio.get_running_loop = lambda: FakeLoop()  # type: ignore[assignment]
        asyncio.sleep = clock.sleep  # type: ignore[assignment]
        try:
            await rl.wait("a.test")
            await rl.wait("b.test")   # 不同域，不应等待
            await rl.wait("a.test")   # 同域，应被节流
        finally:
            asyncio.get_running_loop = original_loop  # type: ignore[assignment]
            asyncio.sleep = original_sleep  # type: ignore[assignment]

    asyncio.run(run())
    assert len(clock.slept) == 1, f"串域等待异常：{clock.slept}"
    assert abs(clock.slept[0] - BASE) < 1e-8


def test_zero_qps_means_no_throttle():
    rl = RateLimiter(0, 0.5)
    clock = VirtualClock()
    original_loop = asyncio.get_running_loop
    original_sleep = asyncio.sleep

    class FakeLoop:
        def time(self):
            return clock.time()

    async def run():
        asyncio.get_running_loop = lambda: FakeLoop()  # type: ignore[assignment]
        asyncio.sleep = clock.sleep  # type: ignore[assignment]
        try:
            for _ in range(5):
                await rl.wait("x.test")
        finally:
            asyncio.get_running_loop = original_loop  # type: ignore[assignment]
            asyncio.sleep = original_sleep  # type: ignore[assignment]

    asyncio.run(run())
    assert clock.slept == []


def test_jitter_is_clamped_to_unit_range():
    assert RateLimiter(10, 5.0).jitter == 1.0
    assert RateLimiter(10, -3.0).jitter == 0.0
    assert RateLimiter(10, 0.3).jitter == 0.3


def test_deterministic_with_seeded_random():
    """固定种子下等待序列必须可复现（证明抖动来自 random 而非环境）。"""
    def sample():
        old = random.getstate()
        try:
            random.seed(20240517)
            return measure_logical(0.5, n=40)
        finally:
            random.setstate(old)

    assert sample() == sample()


def test_jitter_absorbed_by_next_deadline_not_by_sleep_scale():
    """锁住实现：抖动写入 _next，而非缩放 sleep 量。

    用 AST 而非子串匹配——早前版本用 "delay * j" not in src 断言，命中的是
    注释里描述旧缺陷的文字，成为假阴性。
    """
    import ast
    import textwrap

    tree = ast.parse(textwrap.dedent(inspect.getsource(RateLimiter.wait)))

    next_assigns = [
        node.value for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Subscript) and getattr(t.value, "attr", "") == "_next"
                for t in node.targets)
    ]
    assert next_assigns, "未找到对 _next 的赋值"
    assert any("jittered" in ast.dump(v) for v in next_assigns), \
        "_next 未被抖动后的间隔推进"

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "sleep":
            if any(isinstance(a, ast.BinOp) and isinstance(a.op, ast.Mult)
                   for a in node.args):
                raise AssertionError("sleep 仍在按抖动缩放（旧缺陷）")
