// case: p09_A09_contextual_fragment_storage | kind: pos | rule: taint.A-09
// S-09 localStorage.getItem 到 createContextualFragment
var range = document.createRange();
var tpl = localStorage.getItem('tpl');
document.body.appendChild(range.createContextualFragment(tpl));
