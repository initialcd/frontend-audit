// case: x01_P06_param_into_sink | kind: cross | rule: taint.A-01
// P-06 形参绑定：Source 在调用点，Sink 在被调函数体内
var out = document.getElementById('out');
function render(s) {
  out.innerHTML = s;
}
render(location.hash);
