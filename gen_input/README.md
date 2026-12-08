# `gen_input`: Format-Aware DNS/DST1 Input Generator & AFL++ Mutator

`gen_input` is a pure C++17 toolkit integrated into the SymCC repository providing:

1. **Format-aware corpus generation (`gen_input`)**: Byte-level and structure-aware DNS / `DST1` stateful transcript corpus generation with SymCC-assisted exploration (inspired by Pointner et al., *"Generating Inputs for Grammar Mining using Dynamic Symbolic Execution"*).
2. **AFL++ custom mutator (`libafl_dst1_mutator.so`)**: Structure-preserving `DST1` transcript mutator and `DST1Mutator::validatePoisonEligible` structural gate shared by AFL++ and `symcc_fuzzing_helper`.
3. **Source-level selective symbolization forwarding (`SymCCRunner`)**: When header/question freezing (`FreezeDNSHeaderQuestion`) is enabled, `FormatAwareGenerator` forwards explicit payload byte ranges via `SYMCC_SYMBOLIC_RANGES` directly to SymCC instead of relying solely on post-hoc byte overwriting.

> For the Chinese edition, see [`README_ZH.md`](README_ZH.md). Note that the legacy disabled three-phase grammar-mining modules and unused Z3 linkage were removed in Phase 2 (`gen-input-dead-path-cleanup`); `--three-phase` now fails closed explicitly.

---

## Build & Unit Tests

Build from the repository root with `xmake`:

```bash
xmake f -c -m release --backend=qsym -y
xmake build gen_input afl_dst1_mutator test_dns_format test_dst1_mutator
```

Artifacts are emitted under `build/linux/x86_64/release/`:
- `gen_input` — corpus generator binary
- `libafl_dst1_mutator.so` — AFL++ custom mutator shared library (`AFL_CUSTOM_MUTATOR_LIBRARY`)
- `test_dns_format`, `test_dst1_mutator` — C++ unit tests

Run unit & smoke tests:

```bash
xmake run test_dns_format
xmake run test_dst1_mutator
bash test/test_gen_input_three_phase_fail_closed.sh
bash test/test_dst1_mutator_smoke.sh
bash test/test_dst1_structured_splice.sh
```

---

## CLI Usage

```bash
./build/linux/x86_64/release/gen_input [options] <program>
```

### Supported Formats (`-f, --format`)

| Format | Description |
| --- | --- |
| `dns` | RFC 1035 DNS query packet (header + question) |
| `dns-response` | DNS response packet (header + question + answer/authority/additional sections) |
| `dns-poison-response` | Composite cache-poisoning response generation (poison templates + syntax mutation + optional `--hybrid` payload exploration) |
| `dns-stateful-transcript` | `DST1` stateful transcript (`client_query` + `upstream_response_seq` + `post_check_query`; does not support `--hybrid`) |
| `dns-header-question` | DNS response with header/question semantically frozen (`FreezeDNSHeaderQuestion`, forwarding mutable payload byte ranges via `SYMCC_SYMBOLIC_RANGES`) |
| `tlv` | Big-endian Type-Length-Value binary format |

### Options

| Option | Description | Default |
| --- | --- | --- |
| `-o, --output <dir>` | Output directory for generated valid inputs | `/tmp/geninput_output` |
| `-s, --seed <string>` | Initial inline seed string | Empty |
| `--seed-file <path>` | Initial binary seed file | — |
| `--seed-dir <path>` | Seed directory (regular files loaded in lexical order) | — |
| `--seed-dir-limit <n>` | Maximum files loaded from `--seed-dir` (`0` = unlimited) | `0` |
| `-f, --format <name>` | Binary format (see table above) | Byte-by-byte |
| `--mode <name>` | Generation mode (`dns-header-question`) | — |
| `-l, --max-length <n>` | Maximum input length in bytes | `64` |
| `-i, --max-iter <n>` | Maximum exploration iterations | `1000` |
| `-t, --timeout <s>` | SymCC execution timeout per run in seconds | `10` |
| `--max-byte-diff <n>` | Maximum byte difference from parent testcase in format-aware mode | `32` |
| `--hybrid` | Hybrid mode: preserve prefix bytes and explore payload | Disabled |
| `--preserve <n>` | Prefix bytes preserved in `--hybrid` mode | `20` |
| `--tail-focus-last <n>` | Tail-focused mutation window size in bytes | — |
| `--tail-focus-ratio <x>` | Tail-focused mutation ratio in `[0.0, 1.0]` | — |
| `--tail-strategies <csv>` | Tail strategies (`truncate,append,bitflip,rdlength-mismatch,count-mismatch`) | — |
| `-a, --all-chars` | Allow non-printable bytes in byte-by-byte mode | Printable only |
| `-v, --verbose` | Verbose logging | Disabled |
| `--three-phase` | **Removed (fail-closed)**: exits non-zero with explicit removal message | — |
| `-h, --help` | Show usage | — |

---

## Examples

### 1. Generate DNS Query & Poison Response Seeds

```bash
# DNS queries against a SymCC-instrumented parser
./build/linux/x86_64/release/gen_input \
  -f dns -i 100 -o ./query_corpus ./dns_parser_sym

# Composite cache-poisoning responses seeded from query_corpus
./build/linux/x86_64/release/gen_input \
  -f dns-poison-response --hybrid --preserve 20 \
  --seed-dir ./query_corpus -i 128 -o ./response_corpus <target>
```

### 2. Generate `DST1` Stateful Transcripts

```bash
./build/linux/x86_64/release/gen_input \
  -f dns-stateful-transcript \
  --seed-dir ./transcript_seed_mix \
  -i 64 -o ./transcript_corpus <target>
```

### 3. Use `libafl_dst1_mutator.so` with AFL++

`named_experiment/run_named_afl_symcc.sh` automatically wires `AFL_CUSTOM_MUTATOR_LIBRARY=build/linux/x86_64/release/libafl_dst1_mutator.so` (and `AFL_CUSTOM_MUTATOR_ONLY=1` when `DST1_MUTATOR_ONLY=1`).

---

## Source Layout

```text
gen_input/
├── include/
│   ├── BinaryFormat.h          # DNS / TLV binary format descriptors
│   ├── DST1Mutator.h           # DST1 transcript mutator & validatePoisonEligible
│   ├── DST1Transcript.h        # DST1 framing codec
│   ├── FormatAwareGenerator.h  # Format-aware & hybrid generator
│   └── SymCCRunner.h           # Subprocess SymCC runner with SYMCC_SYMBOLIC_RANGES
├── src/
│   ├── BinaryFormat.cpp
│   ├── DST1Mutator.cpp
│   ├── FormatAwareGenerator.cpp
│   ├── SymCCRunner.cpp
│   ├── afl_dst1_mutator.cpp    # AFL++ custom mutator C ABI callbacks
│   └── main.cpp
├── test/
│   ├── dns_parser.c
│   ├── dns_response_parser.c
│   ├── simple_parser.c
│   ├── test_dns_format.cpp
│   └── test_dst1_mutator.cpp
└── xmake.lua
```
