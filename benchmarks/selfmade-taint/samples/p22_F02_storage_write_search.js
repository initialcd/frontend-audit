// case: p22_F02_storage_write_search | kind: pos | rule: taint.F-02
// F-02 是传播节点不是真 Sink：报告措辞为「存储写入点」，severity=low
localStorage.setItem('draft', location.search);
