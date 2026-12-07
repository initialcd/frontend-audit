// case: p16_C03_location_replace_hash | kind: pos | rule: taint.C-03
// S-01 到 location.replace
var target = location.hash.substring(1);
location.replace(target);
