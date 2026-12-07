// case: x02_D02_message_no_origin | kind: cross | rule: taint.D-02
// S-11 event.data 在 message 处理器内未校验 e.origin 即写入 innerHTML
var panel = document.getElementById('panel');
function onMsg(e) {
  panel.innerHTML = e.data;
}
window.addEventListener('message', onMsg);
