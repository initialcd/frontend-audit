// case: n12_N05_dompurify | kind: neg | rule: none
// N-05 DOMPurify.sanitize
var el = document.getElementById('preview');
el.innerHTML = DOMPurify.sanitize(location.hash);
