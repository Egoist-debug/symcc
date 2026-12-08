# Spec Delta

## MODIFIED Requirements

### Requirement: Explicit byte-offset range symbolization
The SymCC runtime SHALL support an explicit byte-range environment variable `SYMCC_SYMBOLIC_RANGES` specifying half-open (`start:end`), open-ended tail (`start:`), inclusive (`start-end`), or single-offset byte intervals to symbolize, SHALL preserve all concrete input bytes so emitted candidate files stay byte-complete, and SHALL fail closed on malformed range specifications while leaving unset behavior fully symbolic.

#### Scenario: Selected byte ranges become symbolic while unselected bytes stay concrete
- **WHEN** a SymCC-instrumented binary executes with `SYMCC_SYMBOLIC_RANGES` restricting symbolic bytes to a payload slice
- **THEN** only bytes inside the configured intervals receive non-null symbolic shadow expressions and differ in solver outputs, while all unselected bytes remain byte-identical to the concrete input

#### Scenario: Open-ended tail range skips fixed header up to input EOF
- **WHEN** a SymCC-instrumented binary executes with `SYMCC_SYMBOLIC_RANGES="12:"` on a variable-length structured packet
- **THEN** bytes at offsets `[0, 12)` remain concrete and byte-identical in generated outputs while all bytes from offset `12` through actual input EOF receive symbolic shadow expressions regardless of input length

#### Scenario: Malformed range syntax fails closed
- **WHEN** `SYMCC_SYMBOLIC_RANGES` contains inverted bounds, negative numbers, an empty left bound such as `:12`, empty tokens, or non-numeric characters
- **THEN** the runtime SHALL reject initialization with an explicit diagnostic error and non-zero exit rather than silently symbolizing all bytes

#### Scenario: Unset selective configuration preserves default behavior
- **WHEN** neither `SYMCC_SYMBOLIC_RANGES` nor `SYMCC_SELECTIVE_MODE` is set
- **THEN** the runtime SHALL preserve full-input symbolization behavior compatible with existing SymCC targets and regression tests
