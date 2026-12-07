// case: p23_A01_unsanitized_slice | kind: pos | rule: taint.A-01
// n10 的阴性对照：同结构但没有 parseInt，必须报
var el = document.getElementById('detail');
var id = location.hash.slice(1);
el.innerHTML = id;
