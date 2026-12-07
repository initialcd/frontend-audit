// case: p17_C04_window_open_param | kind: pos | rule: taint.C-04
// S-10 到 window.open 第 0 参
var params = new URLSearchParams(location.search);
var url = params.get('u');
window.open(url);
