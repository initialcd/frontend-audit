// case: p11_B02_new_function_cookie | kind: pos | rule: taint.B-02
// S-08 document.cookie 读取到 new Function
var body = document.cookie.split('cb=')[1];
var fn = new Function('a', body);
fn(1);
