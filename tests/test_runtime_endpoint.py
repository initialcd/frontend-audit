"""运行时接口记录的落库规则。

这里守的两件事，都是"数据被静默改坏"的典型形态：

1. runtime 与 static 撞在同一个 (URL, 方法) 上时，运行时状态码更可信、应覆盖探测值，
   但 OPTIONS 拿到的 Allow / CORS 头是探测独有的产物，覆盖掉就白丢了。
2. origin 必须能区分"浏览器真的调用过"和"从代码里推断出来的路径"。混为一谈之后，
   接口清单里猜的和事实的就成了同一列，报告读起来像全部验证过。
"""
from __future__ import annotations

import asyncio

from storage.db import Store, new_scan_id

URL = "http://h/api/login"
HASH = "deadbeef"


def _store(tmp_path) -> Store:
    return Store(str(tmp_path / "s.db"), scan_id=new_scan_id(), reuse=False)


def test_runtime_endpoint_inserted_with_origin(tmp_path):
    async def run():
        store = _store(tmp_path)
        await store.save_runtime_endpoint({
            "ep_hash": HASH, "method": "POST", "url": URL,
            "source": "runtime", "status": 401,
        })
        rows = await store.all_endpoints()
        store.close()
        return rows

    rows = asyncio.run(run())
    assert len(rows) == 1
    assert rows[0]["origin"] == "runtime"
    assert rows[0]["status"] == 401
    assert rows[0]["method"] == "POST"


def test_static_endpoint_defaults_to_static_origin(tmp_path):
    async def run():
        store = _store(tmp_path)
        await store.save_endpoint({
            "ep_hash": HASH, "method": "OPTIONS", "url": URL,
            "source": "http://h/app.js", "status": 204,
            "allow": "GET,POST", "cors": "*",
        })
        rows = await store.all_endpoints()
        store.close()
        return rows

    rows = asyncio.run(run())
    assert rows[0]["origin"] == "static"
    assert rows[0]["allow"] == "GET,POST"


def test_runtime_overrides_status_but_keeps_probe_headers(tmp_path):
    async def run():
        store = _store(tmp_path)
        await store.save_endpoint({
            "ep_hash": HASH, "method": "POST", "url": URL,
            "source": "http://h/app.js", "status": 204,
            "allow": "GET,POST", "cors": "*",
        })
        await store.save_runtime_endpoint({
            "ep_hash": HASH, "method": "POST", "url": URL,
            "source": "runtime", "status": 401,
        })
        rows = await store.all_endpoints()
        store.close()
        return rows

    rows = asyncio.run(run())
    assert len(rows) == 1
    assert rows[0]["status"] == 401              # 运行时状态码胜出
    assert rows[0]["origin"] == "runtime"
    assert rows[0]["allow"] == "GET,POST"        # 探测头没被冲掉
    assert rows[0]["cors"] == "*"


def test_stats_separates_runtime_endpoints(tmp_path):
    async def run():
        store = _store(tmp_path)
        await store.save_endpoint({
            "ep_hash": "a", "method": "OPTIONS", "url": "http://h/p1",
            "source": "s", "status": 204, "allow": "", "cors": "",
        })
        await store.save_runtime_endpoint({
            "ep_hash": "b", "method": "GET", "url": "http://h/p2",
            "source": "runtime", "status": 200,
        })
        stats = await store.stats()
        store.close()
        return stats

    stats = asyncio.run(run())
    assert stats["endpoints"] == 2
    assert stats["endpoints_runtime"] == 1
