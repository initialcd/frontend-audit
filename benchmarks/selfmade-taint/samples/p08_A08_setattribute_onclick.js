// case: p08_A08_setattribute_onclick | kind: pos | rule: taint.A-08
// S-01 到 setAttribute 事件属性第 1 参
var btn = document.getElementById('go');
var code = location.hash.slice(1);
btn.setAttribute('onclick', code);
