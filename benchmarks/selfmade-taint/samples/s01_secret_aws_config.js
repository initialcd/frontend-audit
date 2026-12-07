// case: s01_secret_aws_config | kind: sec | rule: secret.aws_ak
// AWS 官方文档示例形态的 AK 硬编码在存储配置里（合成值）
var ossConfig = {
  region: 'us-east-1',
  accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
  bucket: 'demo-bucket'
};
export default ossConfig;
