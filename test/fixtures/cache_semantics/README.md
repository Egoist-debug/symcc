# 缓存共同语义回归

这些是按实际 BIND dump、Unbound `dump_cache`、SmartDNS `cache ver 1.3` 布局构造的离线 fixture，不是单轮真实 resolver 执行记录。C++ `dnslab_core` 单元测试（`dnslab_core_cache_analysis_test`、`dnslab_core_triage_and_cache_test`）直接将文件交给生产 parser（`dnslab_core/src/cache_analysis.cpp`）；SmartDNS 文件为完整二进制缓存。

`cases.tsv` 列为：用例、BIND before、BIND after、secondary 名称、secondary before、secondary after、预期 `diff_class`。`-` 表示已知空快照。两种详情输出开关必须得到相同语义结果。

共同投影忽略 TTL 漂移和实现 metadata，但原始快照仍保留它们。SmartDNS fixture 故意使用 RR TTL=0、cache TTL=600，防止原始 TTL 被替换。负缓存及仅有名称、无 RDATA 的观测必须判为不可比较（`incomparable`），不能当作无差异。
