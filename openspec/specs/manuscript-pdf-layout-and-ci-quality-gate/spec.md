# manuscript-pdf-layout-and-ci-quality-gate Specification

## Purpose

Define verifiable IEEEtran PDF typographical, figure/table geometry, pagination, and GitHub Actions layout-regression requirements for `selective-dse-paper/` so compiled manuscripts render cleanly with zero clipped tables, zero visual collisions, and automated build-log quality gates.

## Requirements

### Requirement: Zero table overflows, zero clipped rows, and in-section float placement
Every table in `selective-dse-paper/tables/` SHALL fit strictly within its column or page text width (`\columnwidth` or `\textwidth`) with zero right-margin overflow, zero collapsed/overprinted columns, zero clipped rows, and natural float placement before References (zero post-References orphan float pages).

#### Scenario: RQ4 case-study table renders completely inside Section IV without clipping or overprinting
- **WHEN** `selective-dse-paper/main.tex` compiles with `pdflatex` + `bibtex`
- **THEN** `tables/tab7_rq4.tex` SHALL wrap its aggregate summary row inside `\textwidth`, allocate non-collapsing balanced widths to all seven columns, display all five case studies (`CS-1` through `CS-5`) plus table notes without vertical clipping or `Float too large` warnings, and allow both Table X and Table XI to render inside Section IV prior to References

#### Scenario: All wide evaluation tables stay within text margins with consistent semantic bolding
- **WHEN** `tables/tab1_positioning.tex`, `tab2_pregate_b.tex`, `tab3_rq1_granularity.tex`, `tab4_rq1_timeout.tex`, `tab5_rq2.tex`, `tab6_rq3.tex`, and `tab8_cve_ttt.tex` are compiled
- **THEN** every table SHALL produce `<= 2 pt` horizontal overfull (`0 pt` target) so no rightmost column overhangs `\toprule`/`\bottomrule` into the right margin, bold emphasis SHALL follow a single unambiguous rule per table (never simultaneously bolding worst and best rows), and comparison columns across multi-panel tables SHALL be populated consistently

### Requirement: Collision-free, font-clean native vector figures and synchronized captions
Every native TikZ/PGFPlots figure in `selective-dse-paper/figures/` SHALL render with zero legend-to-axis, legend-to-bar, or label-to-marker collisions, clean inter-panel margins, zero tiny-font (`< 5 pt`) LaTeX substitution warnings, and captions matching rendered panel contents verbatim.

#### Scenario: Quantitative plots render legible legends, axes, and callouts without occlusion
- **WHEN** `fig3_rq1_granularity.tex`, `fig4_rq1_timeout.tex`, `fig5_p1a_ablation.tex`, `fig6_rq2.tex`, and `fig7_rq3.tex` are compiled into `main.pdf`
- **THEN** `fig3_rq1_granularity` SHALL have zero overlap between Panel (b)'s legend and the y-axis label/ticks and zero overlap between Panel (a)'s `170.0` bar label and `8.09 s` marker/callout; `fig5_p1a_ablation` Panel (b) SHALL display its legend without occluding the `2,340` bar label or clipping the `5,616.7 (-47.1% solv.)` callout and without colliding `1,116` with the edge-count curve; `fig7_rq3` SHALL provide non-crowded horizontal separation between panels `(a)`--`(d)`; and `fig4`/`fig6` callouts SHALL clear plot curves and axis spines

#### Scenario: Architecture and byte-selection schematics compile cleanly with aligned captions
- **WHEN** `fig1_architecture.tex` and `fig2_byte_selection.tex` are compiled into `main.pdf`
- **THEN** `main.log` SHALL report zero `< 5 pt` LaTeX font size substitution warnings, `fig2_byte_selection`'s caption SHALL accurately describe both open-ended tail (`start:`) and multi-interval (`a:b,c:`) byte ranges shown in Panel (b), `fig2`'s `Response-Sections` pill SHALL align cleanly within its column boundaries without obscuring end-ticks, and `fig1` SHALL maintain legible box padding and clean telemetry-arrow clearance

### Requirement: IEEEtran typographical hygiene, breakable code identifiers, and automated CI layout gate
`selective-dse-paper/main.tex`, `references.bib`, and `.github/workflows/build-pdf.yml` SHALL enforce clean two-column typography—breakable inline code macros, caption-safe monospace rendering, review page numbering, clean reference formatting, and zero orphans/widows—backed by automated CI log verification.

#### Scenario: Inline code identifiers and small-caps captions render cleanly without extreme line stretching
- **WHEN** `selective-dse-paper/main.tex` compiles with long snake_case/path identifiers and table captions containing technical names (`libpcap`, `llvm-cov`)
- **THEN** `\code{}` and `\codetiny{}` SHALL allow discretionary line breaks at `_`, `/`, `:`, and `-` (eliminating `Underfull \hbox (badness 10000)` prose gaps and `hyperref` PDF string token warnings), table captions SHALL suppress IEEEtran small-caps stretching on technical tokens, page numbers SHALL appear for double-blind review, and bibliography entries SHALL use uniform IEEE month abbreviations and clean spacing

#### Scenario: GitHub Actions build workflow fails closed on severe layout regressions
- **WHEN** `.github/workflows/build-pdf.yml` compiles `main.tex` on push, pull request, or manual dispatch
- **THEN** the workflow SHALL verify not only zero undefined citations/references, but also zero `Float too large` warnings and zero severe `Overfull \hbox` (> 10 pt) warnings in `main.log`, failing the CI check if any layout regression is introduced
