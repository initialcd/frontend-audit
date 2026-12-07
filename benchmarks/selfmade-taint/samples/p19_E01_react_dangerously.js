// case: p19_E01_react_dangerously | kind: pos | rule: taint.E-01
// 源码级 JSX 样本（线上 bundle 已编译成 createElement，此样本只验证 JSX 路径）
export function Search() {
  const q = new URLSearchParams(location.search).get('q');
  return <div dangerouslySetInnerHTML={{__html: q}} />;
}
