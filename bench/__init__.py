"""评估层：把扫描结果与人工标注比对，产出可比的 precision / recall / F1。

与 core / storage 无耦合，纯同步读写，可独立运行。
"""
