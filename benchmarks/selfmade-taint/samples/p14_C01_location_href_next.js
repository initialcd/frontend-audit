// case: p14_C01_location_href_next | kind: pos | rule: taint.C-01
// S-10 next 参数到 location.href 赋值
var next = new URLSearchParams(location.search).get('next');
location.href = next;
