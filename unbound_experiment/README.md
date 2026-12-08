# `unbound_experiment` 目录说明

本目录保留 `unbound` 差分实验所需的薄兼容外壳与配置模板，不再承担厚业务编排。

## 文件组成

- `run_unbound_afl_symcc.sh`：向 C++ `dnslabctl` 转发的薄兼容 wrapper，仅保留命令路由与环境注入，支持：
  - `fetch`、`dump-cache`、`parse-cache`、`replay-diff-cache`
  - `follow-diff`、`follow-diff-once`、`follow-diff-window`
  - `triage-report`、`campaign-report`、`campaign-close`
- `profiles/poison-stateful.env`：与 `named_experiment/profiles/poison-stateful.env` 对齐的环境变量配置
- `templates/unbound-fuzzme.c`：Unbound 单样本重放入口模板（受管源码补丁位于 [`patch/cache/unbound/`](../patch/cache/unbound/)）

## 边界说明

- **单一真入口**：所有差分重放、闭环截止时间（deadline owner）与报告逻辑均归属 C++ `dnslabctl`（见 [`dnslab_core/README.md`](../dnslab_core/README.md)）。
- **无 Unbound Fuzz Producer**：当前研究主线以 `BIND9` 为单一 producer，旧的 Unbound `build / gen-seeds / start / stop / status` 厚编排命令已移除。
- **补丁归属**：Unbound 仅参与 cache/replay 观测，源码补丁严格收敛在 [`patch/cache/unbound/`](../patch/cache/unbound/)（详见 [`patch/PATCH_LAYOUT.md`](../patch/PATCH_LAYOUT.md)）。
