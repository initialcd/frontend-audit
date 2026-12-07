// case: n05_A08_setattribute_class | kind: neg | rule: none
// 属性名 class 不属于 A-08 危险属性集合
var el = document.getElementById('tab');
el.setAttribute('class', location.hash.slice(1));
