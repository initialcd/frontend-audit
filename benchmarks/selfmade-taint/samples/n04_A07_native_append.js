// case: n04_A07_native_append | kind: neg | rule: none
// 原生 DOM append 插入文本节点，不解析 HTML，即使参数被污染也安全
var el = document.getElementById('list');
el.append(location.hash);
