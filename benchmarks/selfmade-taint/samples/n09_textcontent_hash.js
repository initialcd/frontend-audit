// case: n09_textcontent_hash | kind: neg | rule: none
// textContent 是安全写法，必须不报（防误报的核心样本）
var el = document.getElementById('out');
el.textContent = location.hash;
