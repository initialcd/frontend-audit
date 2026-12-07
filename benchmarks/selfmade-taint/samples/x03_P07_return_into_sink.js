// case: x03_P07_return_into_sink | kind: cross | rule: taint.A-01
// P-07 返回值传播：Source 在被调函数 return 里
var box = document.getElementById('box');
function getQ() {
  return location.search;
}
box.innerHTML = getQ();
