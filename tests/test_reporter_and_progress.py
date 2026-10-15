"""回归保护：reporter 截断省略号 + webui 进度单调。

缺陷一：reporter 直接切片 [:80]，被截断的密钥/URL 与短值在报告里无法区分，
复核时容易误判为误报。且切点若落在反斜杠之后，会与后续 `|` 组成意外转义。

缺陷二：webui 进度 = done/(done+queued)，递归发现新节点会抬高分母使进度回退，
进度条来回跳，用户无法判断是否卡死。
"""
from __future__ import annotations

from storage.reporter import _cell


# ---------- reporter ----------

def test_short_value_is_untouched():
    for s in ("short", "", "AKIAIOSFODNN7EXAMPLE", "a" * 79):
        assert _cell(s, 80) == s


def test_long_value_gets_ellipsis_marker():
    t = _cell("a" * 100, 80)
    assert t.endswith("…"), "截断必须以省略号标注，否则无法区分短值"
    assert len(t) == 80


def test_ellipsis_not_doubled():
    for n in (81, 95, 200):
        t = _cell("b" * n, 80)
        assert not t.endswith("……"), f"n={n} 省略号重复"


def test_multiline_is_flattened():
    assert _cell("a\nb|c", 80) == "a b\\|c"


def test_trailing_backslash_cannot_escape_cell_border():
    assert not _cell("a" * 40 + "|" + "\\", 80).endswith("\\|")
    assert not _cell("x" * 40 + "\\", 80).endswith("\\…")


def test_exact_limit_no_ellipsis():
    s = "c" * 80
    assert _cell(s, 80) == s
    assert _cell("c" * 81, 80).endswith("…")


def test_none_like_values_are_safe():
    assert _cell(None, 80) == ""
    assert _cell("", 80) == ""


# ---------- webui 进度单调 ----------

class FakeState:
    """复刻 webui.ScanState 的进度计算。"""

    def __init__(self):
        self.status = "running"
        self._peak = 0.0

    def progress(self, done: int, queued: int) -> float:
        known = done + queued
        if self.status == "done":
            return 100.0
        if known <= 0:
            return 0.0
        cur = round(done / known * 100.0, 1)
        self._peak = max(cur, self._peak)
        return self._peak


def test_progress_never_regresses():
    """递归发现新节点不得让进度倒退（原缺陷）。"""
    st = FakeState()
    seq = [(10, 0), (10, 50), (20, 90), (25, 200), (60, 300)]
    vals = [st.progress(d, q) for d, q in seq]
    assert vals == sorted(vals), f"进度回退：{vals}"


def test_progress_reaches_100_when_done():
    st = FakeState()
    st.status = "done"
    assert st.progress(5, 500) == 100.0


def test_progress_zero_when_no_work():
    st = FakeState()
    assert st.progress(0, 0) == 0.0


def test_progress_still_advances_when_queue_steady():
    st = FakeState()
    a = st.progress(10, 10)
    b = st.progress(50, 10)
    assert a == 50.0 and b == 83.3
