// case: n08_D01_postmessage_origin | kind: neg | rule: none
// postMessage 指定了目标源
parent.postMessage({ready: true}, 'https://a.example.com');
