# UHT export

Node.js 22+ external plugin using Psychokinesis over stdio. Build the Release host first. Run from the repository root.

~~~powershell
dotnet build -c Release
node plugins/uht-export/collect.mjs "GAME.exe" "GAME.jmap" "UHTHeaderDump" "NEW_OUTPUT"
node plugins/uht-export/render.mjs "UHTHeaderDump" "NEW_OUTPUT"
node tests/uht-export.mjs "UHTHeaderDump" "NEW_OUTPUT"
~~~

Collect requires a new directory. Render reuses the evidence without launching the VM. Reserve that directory for generated files. Rendering again replaces exported source files. Keep manual edits in the review overlay. Treat the input tree and overlays as trusted local files.

The scanner targets UHT module/Public and module/Private trees with single-line UFUNCTION macros and regular definitions. It masks comments and literals and balances braces. It matches module, reflected class and method, normalizing _Implementation. Constructors, ambiguous matches, custom bodies and declarations without definitions stay intact. Constant and default returns are considered generated stubs. This is not a general C++ parser.

The collector shares one PE and one jmap handle, unloads each result slice and saves evidence in _analysis. It considers a unique uncommon direct call following a possible FFrame code update in the same block. The wrapper and native candidate remain separate. The call heuristic can miss cross-block calls or select helpers. CFG completeness does not prove a prototype. Generated analysis is inactive by default.

For manual review supply _analysis/review.json keyed by /Script/Module.Class:Method. Each record must include exe and jmap hashes from bindings.json, wrapper, target, note and body. The target must appear in the wrapper's direct calls. Optional evidence selects a JSON basename for an independently recovered target. Only reviewed bodies become active. Optional _analysis/views.json maps symbol paths to alternate evidence basenames, e.g. a semantic projection of the same wrapper. Keep all addresses as hexadecimal strings.

index.tsv records original and exported lines, status, entry points, CFG completeness and evidence. summary.json records totals. Run node tests/uht-export.mjs without arguments for the parser regression alone.
## Cross-block export

Use a Release build from this revision. To import a trusted previous review and compare the two exports, run from the repository root with Node 22+.

~~~powershell
node plugins/uht-export/collect.mjs GAME.exe GAME.jmap UHT NEW_OUTPUT PREVIOUS_OUTPUT
node plugins/uht-export/transfer.mjs GAME.exe GAME.jmap UHT NEW_OUTPUT
node plugins/uht-export/render.mjs UHT NEW_OUTPUT
node plugins/uht-export/compare.mjs PREVIOUS_OUTPUT NEW_OUTPUT
node tests/uht-export.mjs UHT NEW_OUTPUT
~~~

ue_unwrap examines direct calls dominated by a write to the incoming FFrame code slot. SSA follows register copies and agreeing phi sources. Stack loads identify storage, without assuming stable contents. For instance methods the receiver must originate at incoming RCX. The plugin considers a unique target occurrence found in at most three distinct wrappers. Static methods lack receiver evidence. Hidden results, unsupported signatures and large output can use a raw fallback marked abiWarning. Coverage counts are candidates.

ue_lower supplies typed member and call facts and straight-line HIR for small complete functions. cpp.mjs lowers supported scalar expressions and statements to a typed C++ subset. For larger functions it uses site-specific substitutions and retains unrecognized statements. TArray and FString layout projections are distinct from inferred TMap index helpers. The latter require matching target and map type across at least two reviews. FindIndexByHash denotes pseudocode.

Review import checks hashes and direct edges and registers scoped aliases in the analysis session. Optional transfer compares complete paged instruction streams with normalized branches and resolved RIP operands, requiring a single differing receiver adjustment and matching reflected field types. Transferred bodies remain inactive in the analysis view. Compare checks existing review bodies and computes lexical counts on shared complete native targets only. For the local December 2026 corpus run node tests/ue-lowering.mjs GAME.exe GAME.jmap NEW_OUTPUT.

## Function AST

The collector requests `ast: true` for native candidates. Inspect `ast` alongside `code` in each candidate JSON. The tree retains machine-level Native nodes and Raw fallbacks when higher-level recovery is incomplete. A complete CFG does not guarantee a fully typed C++ body. A recovered hidden return keeps the ABI buffer visible. Run `node tests/function-ast.mjs <export-directory>` to check the KARDS export.

## Source project view

After rendering, create a separate reading project. Keep the rendered input available for evidence links.

~~~powershell
node plugins/uht-export/project.mjs GAME.exe GAME.jmap RENDERED PROJECT 2
node tests/uht-project.mjs PROJECT
~~~

Open Recovered.code-workspace. Source mirrors UHT modules and exposes native pseudocode in method bodies. Wrapper-only views remain comments. This output is for reading and navigation, with unknown ABI types and semantic placeholders. Existing reviews take precedence. Edit overlays in PROJECT, since regeneration replaces generated sources.

* manual.json maps reflected paths to {wrapper, target, note, body, calls?}. Use hexadecimal strings from the bindings. Optional calls lists additional direct target VAs verified during manual analysis.
* native-manual.json maps helper VAs to {signature, note, body}. The signature must retain sub_<hex> and omit the opening brace. Use a body without enclosing braces.
* native-names.json maps helper VAs to {name, note}. Choose a unique C++ identifier and describe the evidence for the name. The generator substitutes identifiers in declarations, definitions and calls while retaining the original VAs in the overlays, comments and index. See names.tsv for inferred names and their locations.
* identity.json pins the input hashes. The helper cache is scoped to this project. Use a fresh project for a new binary or to recompute all helper analyses after changing the backend.
* functions.tsv and helpers.tsv give locations relative to Source. Evidence links are relative to PROJECT. calls.tsv covers references from the raw and edited views, including optional manually supplied edges. review-queue.tsv ranks unreviewed native bodies with at least ten low-level tokens by raw text length.

The last argument sets breadth-first expansion depth from 1 (default) to 4. A single image and jmap session serves cache misses. Each slice is unloaded after use. Helpers get one definition per VA. The shortest paths from UHT callers determine file ownership. Shared references use per-module or cross-module files. Unknown indirect targets are outside the index. Depth-limit rows have no body. A failed recovery is recorded separately and sets a nonzero exit status.

Set PK_INLINE_GLOBAL=1 for optional image-wide direct-call checks during collect.mjs. Set PK_NATIVE_NAMES to the matching native-names.json path to protect manually named helpers. Use a fresh collection directory to preserve old evidence. The host records inlineTrials and scoped InlineFrame nodes. Project rendering keeps manual overlays authoritative.
