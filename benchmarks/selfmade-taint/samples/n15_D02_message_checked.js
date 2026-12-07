// case: n15_D02_message_checked | kind: neg | rule: none
// message 处理器先校验 e.origin 再使用（x02 的反例）
var panel = document.getElementById('panel');
function onMsg(e) {
  if (e.origin !== 'https://a.example.com') return;
  panel.textContent = e.data;
}
window.addEventListener('message', onMsg);
