// case: s04_version_package_meta | kind: secneg | rule: none
// 库版本号元数据，正则 version 规则会命中但不是漏洞（复现 0.154 场景）
var pkg = {
  name: 'demo-app',
  version: '3.29.1',
  deps: { axios: '0.21.1', sass: '1.32.13' }
};
export default pkg;
