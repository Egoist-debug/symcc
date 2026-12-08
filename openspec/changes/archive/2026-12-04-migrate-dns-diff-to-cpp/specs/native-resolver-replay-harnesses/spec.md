# Spec Delta: native-resolver-replay-harnesses

## Purpose

Provide native C++ replay execution, DNS wire response validation, controlled upstream response injection, and cache state dumping for secondary DNS resolvers without spawning Python harness subprocesses.

## ADDED Requirements

### Requirement: Native DNS wire response validation
The system SHALL validate DNS response packets against DNS wire syntax and the originating query before marking `response_accepted` or `second_query_hit` true, rejecting local errors, identity mismatches, and malformed resource records.

#### Scenario: Negative-control rejection for local error responses
- **WHEN** a resolver returns `NOTIMP`, `REFUSED`, or `SERVFAIL` with a matching transaction ID and Question
- **THEN** the response validator SHALL reject the packet and `response_accepted` MUST remain `0`

#### Scenario: Rejection of mismatched ID, Question, or truncated RR
- **WHEN** a response has a mismatched transaction ID, mismatched Question QNAME/QTYPE/QCLASS, or a truncated resource record / invalid compression pointer
- **THEN** the response validator SHALL reject the packet and `response_accepted` MUST remain `0`

#### Scenario: Acceptance of valid positive, NXDOMAIN, and NODATA answers
- **WHEN** a resolver receives a matching query and returns a well-formed `NOERROR` or `NXDOMAIN` response with valid RR lengths and compressed names
- **THEN** the response validator SHALL accept the packet so `response_accepted` can be evaluated to `1`

### Requirement: Controlled upstream byte fidelity and send-fact tracking
The controlled upstream responder SHALL replay forged responses from a DST1 transcript while rewriting only the 2-byte transaction ID to match the incoming upstream query and SHALL record `fake_reply_dispatched=1` only after a matching query triggers a successful socket send.

#### Scenario: Byte fidelity across forged response injection
- **WHEN** the upstream responder injects a forged DNS response for a matching query
- **THEN** every byte after the 2-byte transaction ID SHALL remain identical to the transcript response payload

#### Scenario: Missing fetch or failed send leaves dispatch false
- **WHEN** no matching upstream query arrives or the socket send operation fails
- **THEN** `resolver_fetch_started` or `fake_reply_dispatched` SHALL remain `0` and `response_accepted` MUST be `0`

### Requirement: Native replay and cache dump for secondary resolvers
The system SHALL execute `dnsmasq`, `smartdns`, `maradns` (Deadwood), and `knot-resolver` natively in C++ in both `run` and `dump` modes, producing identical `ORACLE_SUMMARY` fields, native logs, and cache dump artifacts without invoking Python.

#### Scenario: Dnsmasq native replay and SIGUSR1 cache dump
- **WHEN** `dnslabctl adapter-replay` or `sync-replay` runs against `dnsmasq` with a valid DST1 transcript
- **THEN** the native driver SHALL run `dnsmasq --no-daemon`, perform client query and post-check query against the controlled upstream, send `SIGUSR1` to flush cache statistics to stderr, and emit `ORACLE_SUMMARY` and cache dump files

#### Scenario: SmartDNS native replay with 48-byte empty cache fallback
- **WHEN** `smartdns` runs on an input that does not populate a persistent cache file of at least 48 bytes
- **THEN** the native driver SHALL write the standard 48-byte empty cache header (`cache ver 1.3`) to the cache dump path and emit valid `ORACLE_SUMMARY` output

#### Scenario: MaraDNS Deadwood native replay with sandbox shim and UDP/TCP upstream
- **WHEN** `maradns` runs in a non-root environment requiring `dwood3rc` configuration
- **THEN** the native driver SHALL load the `LD_PRELOAD` sandbox shim, serve both UDP and TCP upstream sockets, dump `MARADNS_CACHE_DUMP` entries parsed from Deadwood logs, and clean up child processes

#### Scenario: Knot Resolver native replay with Lua policy and LMDB cleanup
- **WHEN** `knot-resolver` completes a native replay run
- **THEN** the native driver SHALL configure `kresd.config.lua` pointing to the controlled upstream, inject the local `libknot` runtime path, record `KNOT_RESOLVER_CACHE_DUMP` entries when post-check hits cache without upstream queries, and clean temporary `data.mdb`/`lock.mdb`/`ruledb` state

#### Scenario: Timeout produces controlled failure exit status
- **WHEN** a secondary resolver fails to respond within the configured per-sample timeout
- **THEN** the native driver SHALL terminate the resolver process cleanly, emit `ORACLE_SUMMARY` with `timeout=1`, and return exit code `6`
