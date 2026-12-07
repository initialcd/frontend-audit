// case: n02_A01_innerhtml_const_var | kind: neg | rule: none
// 右值是变量但来源是常量——只看 Sink 不看数据流的方案会在这里误报（消融关键样本）
var el = document.getElementById('title');
var title = 'Welcome';
el.innerHTML = title;
