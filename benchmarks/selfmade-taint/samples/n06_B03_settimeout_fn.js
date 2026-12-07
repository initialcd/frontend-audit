// case: n06_B03_settimeout_fn | kind: neg | rule: none
// setTimeout 第 0 参是函数标识符
function tick() { console.log(Date.now()); }
setTimeout(tick, 100);
