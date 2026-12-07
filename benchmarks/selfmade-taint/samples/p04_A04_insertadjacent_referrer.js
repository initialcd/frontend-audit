// case: p04_A04_insertadjacent_referrer | kind: pos | rule: taint.A-04
// S-06 document.referrer 经拼接 P-02 到第 1 参
var list = document.getElementById('history');
list.insertAdjacentHTML('beforeend', '<li>' + document.referrer + '</li>');
