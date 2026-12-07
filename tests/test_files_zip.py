"""前端代码打包下载：落盘目录原样压成一个 zip。

这个功能的用途是「审计跑完后把源码带走」——一次任务几百个域就是上千个文件，
没有打包就只能靠清单一页页点。守四件事：

1. 压缩包里保留 <主机名>/<URL路径> 的原始层级，解压后目录结构不变；
2. 空目录不算成功，要能明确报「还没有文件」；
3. 单个文件读不了不能让整包失败；
4. 目录外的符号链接不许被塞进包里。
"""
from __future__ import annotations

import zipfile

from webui import _pack_dir_to_zip


def test_pack_keeps_original_layout(tmp_path):
    base = tmp_path / "downloads-audit" / "scan-1"
    (base / "www.a.com" / "assets" / "js").mkdir(parents=True)
    (base / "www.a.com" / "index.html").write_text("<html>a</html>", encoding="utf-8")
    (base / "www.a.com" / "assets" / "js" / "chunk-1.js").write_text(
        "var a=1;", encoding="utf-8")

    out = tmp_path / "code.zip"
    count = _pack_dir_to_zip(base, out)

    assert count == 2
    with zipfile.ZipFile(out) as zf:
        names = sorted(zf.namelist())
    # 主机名与 URL 路径层级原样保留，解压即可直接对着源码复核
    assert names == [
        "www.a.com/assets/js/chunk-1.js",
        "www.a.com/index.html",
    ]


def test_pack_empty_dir_returns_zero(tmp_path):
    base = tmp_path / "empty"
    base.mkdir()
    out = tmp_path / "code.zip"

    assert _pack_dir_to_zip(base, out) == 0
    with zipfile.ZipFile(out) as zf:
        assert zf.namelist() == []


def test_pack_content_is_intact(tmp_path):
    """压缩再解出来，字节必须一致——源码被改动一个字，后续 AST 分析就全错。"""
    base = tmp_path / "d"
    base.mkdir()
    payload = b"function f(x){return x.innerHTML;}\n// \xe4\xb8\xad\xe6\x96\x87\xe6\xb3\xa8\xe9\x87\x8a\n"
    # 用 write_bytes 而非 write_text：Windows 下 write_text 会把 \n 翻成 \r\n，
    # 那样测的就不是「打包是否无损」而是「换行转换」。
    (base / "app.js").write_bytes(payload)

    out = tmp_path / "code.zip"
    _pack_dir_to_zip(base, out)

    with zipfile.ZipFile(out) as zf:
        assert zf.read("app.js") == payload
