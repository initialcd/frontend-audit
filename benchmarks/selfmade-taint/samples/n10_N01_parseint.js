// case: n10_N01_parseint | kind: neg | rule: none
// N-01 parseInt 净化后只剩数字
var el = document.getElementById('detail');
var id = parseInt(location.hash.slice(1), 10);
el.innerHTML = id;
