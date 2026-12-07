// case: s06_form_rule_password | kind: secneg | rule: none
// 表单校验规则 password: 'required'——generic_secret 正则会命中，但这是校验规则名不是口令
var rules = {
  username: 'required',
  password: 'required'
};
export default rules;
