"""三层去重：URL 规范化哈希（跨轮次持久化）、响应内容哈希、接口探测去重。

内容哈希按用途分成两个集合，刻意不复用：
- `audited_contents`：已送过 LLM 的内容，避免重复消耗 token；
- `downloaded_contents`：纯下载模式已落盘的内容，避免重复写盘。

二者必须分开。若共用一个集合，下载模式落盘记下的哈希会在下一轮审计模式
（同一 state.db 断点续跑）被当成"已审计"，导致该文件不再送 LLM，
静默漏掉敏感信息。历史上这个坑表现为"重扫后 findings 不再增长"。
"""
from __future__ import annotations


class Dedup:
    def __init__(self) -> None:
        # URL 级去重：启动时从 SQLite 载入历史，实现断点续跑
        self.seen_urls: set[str] = set()
        # 内容级去重（审计用途）：已送 LLM 的内容哈希
        self.audited_contents: set[str] = set()
        # 内容级去重（下载用途）：已落盘的内容哈希
        self.downloaded_contents: set[str] = set()
        # 接口多方法探测去重（单次运行内）
        self.probed_endpoints: set[str] = set()

    def seen_url(self, h: str) -> bool:
        return h in self.seen_urls

    def mark_url(self, h: str) -> None:
        self.seen_urls.add(h)

    def seen_content(self, h: str) -> bool:
        return h in self.audited_contents

    def mark_content(self, h: str) -> None:
        self.audited_contents.add(h)

    def seen_downloaded(self, h: str) -> bool:
        return h in self.downloaded_contents

    def mark_downloaded(self, h: str) -> None:
        self.downloaded_contents.add(h)

    def seen_endpoint(self, h: str) -> bool:
        return h in self.probed_endpoints

    def mark_endpoint(self, h: str) -> None:
        self.probed_endpoints.add(h)
