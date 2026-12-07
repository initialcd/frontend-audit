// case: p18_D01_postmessage_star | kind: pos | rule: taint.D-01
// 目标源为 '*'，凭证可被任意嵌入方收到（D-01 是配置缺陷，不依赖 Source）
parent.postMessage({token: localStorage.getItem('token')}, '*');
