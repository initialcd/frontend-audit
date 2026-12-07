// case: p02_A02_innerhtml_append_search | kind: pos | rule: taint.A-02
// S-02 经非净化函数 P-05（decodeURIComponent 不是净化器）
var out = document.querySelector('#log');
out.innerHTML += decodeURIComponent(location.search);
