// case: n13_N08_const_ternary | kind: neg | rule: none
// N-08 条件被污染但两个分支都是常量，结果不可控
var el = document.getElementById('flag');
el.innerHTML = location.hash ? 'yes' : 'no';
