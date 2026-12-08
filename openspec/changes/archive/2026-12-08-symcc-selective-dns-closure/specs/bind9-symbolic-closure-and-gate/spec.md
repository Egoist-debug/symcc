# Spec Delta: bind9-symbolic-closure-and-gate

## Purpose

Establish a multi-class real `BIND9` seven-stage symbolic closure verification suite, a controlled Full-vs-Selective and equal-CPU-budget micro-benchmark, and a falsifiable Go/No-Go gate determining whether Phase 3 (Direction A) or Phase 4 (Direction B) proceeds.

## ADDED Requirements

### Requirement: Curated DST1 verification corpus and seven-stage BIND9 closure verification
The verification suite SHALL evaluate at least `5` distinct valid `DST1` seed classes (`A`/`AAAA`, `CNAME`/`DNAME`, `NS`+Glue/Bailiwick, DNS compression pointer, and `NXDOMAIN`/`NODATA`/`SOA` negative responses) through all seven real `BIND9` closure stages without synthetic parsers or manual memory marking.

#### Scenario: Seven-stage closure verified end-to-end on real BIND9
- **WHEN** a curated `DST1` seed runs through `test/test_bind9_selective_symbolic_closure.sh` against synchronized `v9.20.22-symcc` and `v9.20.22-afl`
- **THEN** the harness records shadow arrival at RDATA parsing (`_sym_read_memory != NULL`), Z3 candidate generation, strict `DST1` poison-eligibility acceptance, concrete `afl-showmap` edge or reply/cache delta on `BIND9`, and genuine `afl-fuzz -F` import (`sync:foreign_0` with matching SHA-256)

### Requirement: Controlled Full-vs-Selective and equal-CPU-budget comparison
The verification suite SHALL compare Full symbolization against `dst1_response_rdata` and `dst1_response_sections` across all curated seeds, and SHALL execute a bounded equal-CPU-core-time micro-benchmark (accounting for helper/Z3 CPU) comparing Selective SymCC + AFL against pure AFL+DST1 on `BIND9`.

#### Scenario: Full vs Selective and equal-CPU benchmarks record complete provenance
- **WHEN** the Phase 2 benchmark runs across curated seeds and the bounded equal-CPU-time window
- **THEN** machine-readable outputs record per-seed symbolic byte count, wall time, solver time, timeout rate, poison-eligibility rate, unique concrete AFL edges, and oracle state transitions with full binary and seed SHA-256 provenance

### Requirement: Falsifiable quantitative Go/No-Go gate and verdict artifact
Phase 2 SHALL emit `phase2_go_no_go.json` and `docs/Phase2GoNoGoReport.md` rendering an explicit `GO_PHASE3_DIRECTION_A` or `NOGO_PHASE4_DIRECTION_B` verdict strictly from the measured thresholds and updating `openspec/ROADMAP.md` accordingly.

#### Scenario: Go verdict criteria satisfied for Phase 3 Direction A
- **WHEN** shadow reaches `dns_rdata_fromwire` on at least `80%` (`>= 4/5`) of curated seeds, selective mode achieves mean per-seed wall time `<= 15s` and timeout rate `< 20%`, at least `2` distinct seed classes yield valid solved candidates with concrete `BIND9` edge/state changes imported via `afl-fuzz -F`, and the equal-CPU micro-benchmark shows positive unique coverage or frontier gain over pure AFL+DST1
- **THEN** `phase2_go_no_go.json` SHALL record verdict `GO_PHASE3_DIRECTION_A` and authorize Phase 3 planning

#### Scenario: No-Go trigger diverts cleanly to Phase 4 Direction B
- **WHEN** shadow is lost before RDATA consumption on `> 20%` of seeds, OR selective mode exhibits `>= 20%` timeouts or `> 15s` mean latency with zero valid branch-changing candidates, OR the equal-CPU micro-benchmark yields zero net unique coverage/semantic gain over pure AFL+DST1
- **THEN** `phase2_go_no_go.json` SHALL record verdict `NOGO_PHASE4_DIRECTION_B` with measured root-cause evidence and direct Phase 4 planning without fabricating hybrid advantage
