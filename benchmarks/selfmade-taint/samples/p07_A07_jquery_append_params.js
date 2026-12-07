// case: p07_A07_jquery_append_params | kind: pos | rule: taint.A-07
// S-10 URLSearchParams.get 经拼接到 jQuery .append()
var params = new URLSearchParams(location.search);
var row = '<li>' + params.get('q') + '</li>';
$('#list').append(row);
