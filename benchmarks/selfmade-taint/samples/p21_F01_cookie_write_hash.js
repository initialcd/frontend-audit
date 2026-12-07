// case: p21_F01_cookie_write_hash | kind: pos | rule: taint.F-01
// S-01 写入 document.cookie（Cookie 注入）
document.cookie = 'lang=' + location.hash.slice(1);
