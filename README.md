# k-digest-blake3

K0304 · 树形摘要 · **v0.2.0** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

BLAKE3 无密钥 32 字节摘要，增量压缩和二叉树合并。独立向量来自 blake3 1.0.10。

## 架构与安装

公开接口与实现位于 [`digest_blake3.k`](digest_blake3.k)。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import digest_blake3;`：

```sh
k add kense-labs/k-digest-blake3 --version "^0.2.0"
k lock
k audit
```

## 本地验证与版本演进

[实现](digest_blake3.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：26 个长度（0 至 5000）输入字节为索引模 251，每项均核对中点分段和首位翻转的错误向量。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
