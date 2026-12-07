// case: n11_N03_encodeuricomponent | kind: neg | rule: none
// N-03 encodeURIComponent 后 < > 被百分号编码
var el = document.getElementById('share');
el.innerHTML = encodeURIComponent(location.search);
