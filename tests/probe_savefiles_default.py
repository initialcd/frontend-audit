"""临时探针：端到端验证「审计模式默认同时保存前端代码」。

不起真浏览器、不调 LLM，只验证一件事：前端不再传 save_files 时，
后端仍会把抓到的 HTML/JS 落盘。这是用户提的第二个问题。

    python tests/probe_savefiles_default.py 8801
"""
from __future__ import annotations

import json
import sys
import urllib.request
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def api(url: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data else "GET",
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"{}")


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8801
    base = f"http://127.0.0.1:{port}"

    # 关键：请求体里故意不带 save_files，模拟"用户什么都没勾"
    body = {
        # webui.py:874 seeds_raw = str(params.get("seeds","")) → 必须是换行分隔字符串
        "seeds": "http://127.0.0.1:8899/\n",
        # webui.py:889 parse_domains(str(...)) → 同样是换行/逗号分隔字符串
        "domains": "127.0.0.1",
        "depth": 1,
        "concurrency": 3,
        "qps": 5,
        "llm": False,
        "offline": True,
        "render_mode": "off",
        "mode": "audit",
        "force": True,
    }
    res = api(base + "/api/scan", body)
    print("启动:", res)
    if res.get("error"):
        print("启动失败，先放弃旧任务再试")
        api(base + "/api/scan/abandon", {})
        res = api(base + "/api/scan", body)
        print("重试:", res)

    for _ in range(60):
        s = api(base + "/api/scan/status")
        if s.get("status") in ("done", "error", "cancelled", "idle"):
            break
        time.sleep(1)

    print(f"结束状态: {s.get('status')}  save_files={s.get('save_files')}  "
          f"节点={s.get('total_nodes')}  落盘={s.get('downloaded')}")
    print("保存目录:", s.get("download_dir"))
    d = s.get("download_dir")
    if not d:
        print("FAIL: 没有保存目录")
        return
    files = [p for p in Path(d).rglob("*") if p.is_file()]
    print(f"目录内文件数: {len(files)}")
    for p in files[:8]:
        print("  ", p.relative_to(d).as_posix(), p.stat().st_size, "B")
    print("结果:", "PASS" if files else "FAIL")


if __name__ == "__main__":
    main()
