// case: p01_A01_innerhtml_hash | kind: pos | rule: taint.A-01
// S-01 location.hash 经变量 P-01 到 innerHTML
var el = document.getElementById('out');
var h = location.hash;
el.innerHTML = h;
