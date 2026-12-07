// case: p06_A06_jquery_html_windowname | kind: pos | rule: taint.A-06
// S-07 window.name 到 jQuery .html()
var name = window.name;
$('#box').html(name);
