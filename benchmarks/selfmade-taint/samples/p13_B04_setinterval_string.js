// case: p13_B04_setinterval_string | kind: pos | rule: taint.B-04
// S-01 拼进字符串形式的 setInterval 第 0 参
setInterval('tick("' + location.hash + '")', 500);
