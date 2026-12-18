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
