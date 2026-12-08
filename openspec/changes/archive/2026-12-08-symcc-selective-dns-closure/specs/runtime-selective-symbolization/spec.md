# Spec Delta: runtime-selective-symbolization

## Purpose

Provide selective byte-range and DST1-aware symbolic input marking, `_exit(0)`-safe selective telemetry, and source-level range configuration in `gen_input`, while preserving the SymCC runtime's existing lock hierarchy and `mmap64` offset semantics.

## ADDED Requirements

### Requirement: Explicit byte-offset range symbolization
The SymCC runtime SHALL support an explicit byte-range environment variable `SYMCC_SYMBOLIC_RANGES` specifying half-open or inclusive byte intervals to symbolize, SHALL preserve all concrete input bytes so emitted candidate files stay byte-complete, and SHALL fail closed on malformed range specifications while leaving unset behavior fully symbolic.

#### Scenario: Selected byte ranges become symbolic while unselected bytes stay concrete
- **WHEN** a SymCC-instrumented binary executes with `SYMCC_SYMBOLIC_RANGES` restricting symbolic bytes to a payload slice
- **THEN** only bytes inside the configured intervals receive non-null symbolic shadow expressions and differ in solver outputs, while all unselected bytes remain byte-identical to the concrete input

#### Scenario: Malformed range syntax fails closed
- **WHEN** `SYMCC_SYMBOLIC_RANGES` contains inverted bounds, negative numbers, empty tokens, or non-numeric characters
- **THEN** the runtime SHALL reject initialization with an explicit diagnostic error and non-zero exit rather than silently symbolizing all bytes

#### Scenario: Unset selective configuration preserves default behavior
- **WHEN** neither `SYMCC_SYMBOLIC_RANGES` nor `SYMCC_SELECTIVE_MODE` is set
- **THEN** the runtime SHALL preserve full-input symbolization behavior compatible with existing SymCC targets and regression tests

### Requirement: DST1-aware automatic selective symbolization
The SymCC runtime SHALL support `SYMCC_SELECTIVE_MODE` (`dst1_response_rdata`, `dst1_response_sections`, `dst1_response_full`) and optional `SYMCC_SELECTIVE_RESPONSE_INDEX`, automatically parsing `DST1` framing and DNS wire sections so only the targeted response payload or RDATA bytes become symbolic while failing closed to concrete on invalid DST1 input.

#### Scenario: RDATA mode restricts symbolic taint to response RDATA bytes
- **WHEN** a `DST1` input is processed with `SYMCC_SELECTIVE_MODE=dst1_response_rdata`
- **THEN** the `DST1` magic/length prefix, `client_query`, `post_check_query`, response DNS headers, and response Question sections remain concrete, and only RDATA payloads within selected responses receive symbolic shadow

#### Scenario: Sections mode restricts symbolic taint to post-question response sections
- **WHEN** a `DST1` input is processed with `SYMCC_SELECTIVE_MODE=dst1_response_sections`
- **THEN** only bytes from each selected response's post-question sections (`Answer`/`Authority`/`Additional`) become symbolic while `DST1` headers, queries, and response headers remain concrete

#### Scenario: Response index filter targets a single upstream response
- **WHEN** `SYMCC_SELECTIVE_RESPONSE_INDEX=1` is set on a multi-response `DST1` input
- **THEN** only offsets belonging to response index `1` become symbolic while response `0` and other indices remain concrete

#### Scenario: Invalid or truncated DST1 fails closed under DST1 selective mode
- **WHEN** a non-DST1 or length-corrupted input is supplied while `SYMCC_SELECTIVE_MODE` is set to a `dst1_*` mode
- **THEN** the runtime SHALL keep the input concrete, emit a diagnostic warning, and avoid creating spurious constraints over header bytes

### Requirement: Opt-in selective symbolization telemetry and lock-order preservation
The SymCC runtime SHALL flush opt-in selective symbolization statistics to `SYMCC_SELECTIVE_STATS_FILE` reliably even when a target exits via `_exit(0)`, SHALL leave default standard error clean when unset, and SHALL integrate selective state without violating the `FILE *` -> `inputIoMutex()` -> `runtimeMutex()` lock order or `mmap64` offset accuracy.

#### Scenario: Opt-in telemetry records selective coverage metrics across _exit(0) targets
- **WHEN** `SYMCC_SELECTIVE_STATS_FILE` is set during a SymCC run whose target exits via `_exit(0)`
- **THEN** the runtime writes total input bytes, symbolic byte count, resolved offset intervals, and generated testcase counts to that path while leaving default stderr clean when unset

#### Scenario: Selective symbolization preserves lock hierarchy and mmap64 offset accuracy
- **WHEN** an instrumented multi-threaded or `mmap64`-based binary runs with `SYMCC_SYMBOLIC_RANGES` or `SYMCC_SELECTIVE_MODE` enabled
- **THEN** concurrent input I/O, `flockfile` interleavings, and nonzero-offset `mmap64` reads attribute symbolic expressions strictly to matching intervals without lock inversions or offset shifts

### Requirement: Source-level selective symbolization in gen_input
When `gen_input` runs with header/question freezing enabled, it SHALL pass computed payload offset intervals to SymCC via `SYMCC_SYMBOLIC_RANGES` so SymCC generates candidates that natively preserve the frozen DNS header and question bytes.

#### Scenario: Frozen header/question bytes are preserved natively by SymCC
- **WHEN** `gen_input` executes SymCC on a DNS response seed with header/question freezing enabled
- **THEN** the runtime receives `SYMCC_SYMBOLIC_RANGES` covering only post-question payload bytes and solver candidates preserve the reference header/question bytes prior to post-checks
