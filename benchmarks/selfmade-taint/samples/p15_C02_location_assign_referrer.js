// case: p15_C02_location_assign_referrer | kind: pos | rule: taint.C-02
// S-06 到 location.assign
var back = document.referrer;
location.assign(back);
