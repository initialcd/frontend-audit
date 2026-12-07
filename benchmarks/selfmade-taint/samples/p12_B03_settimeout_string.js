// case: p12_B03_settimeout_string | kind: pos | rule: taint.B-03
// S-02 拼进字符串形式的 setTimeout 第 0 参（BinaryExpression）
var q = location.search;
setTimeout('render(' + q + ')', 100);
