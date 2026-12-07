// case: p03_A03_outerhtml_template | kind: pos | rule: taint.A-03
// S-02 经模板字符串 P-03
var box = document.getElementById('box');
var q = location.search;
box.outerHTML = `<div>${q}</div>`;
