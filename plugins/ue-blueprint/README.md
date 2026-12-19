# UE Blueprint

This optional offline plugin reads UE 5.6 PAKs using CUE4Parse and jmap. It exports Kismet pseudocode with script offsets, serialized defaults, typed reference edges and an on-demand, read-only MCP query server. Existing UHT export files are read as evidence. Use a dedicated output directory for each build. Do not commit keys or asset dumps.

## Build and extract

From the repository root, use .NET 10, Node.js 22 or newer, and [CUE4Parse](https://github.com/FabianFG/CUE4Parse) at revision a098f0b6f87372e95d42701216159961eb691948. Check out the dependency at .local/cue or set CueRoot to its absolute checkout directory during build. CUE4Parse is distributed under Apache-2.0.

~~~powershell
dotnet build plugins/ue-blueprint -c Release -p:CUE4PARSE_SKIP_NATIVE=true
Read-Host -MaskInput 'PAK key' | dotnet plugins/ue-blueprint/bin/Release/net10.0/Blueprint.dll $paks $jmap $output
node plugins/ue-blueprint/index.mjs $output $jmap $matchingUhtProject
node tests/blueprint.mjs $output
~~~

The last test uses the KARDS corpus. The extractor accepts an optional fourth argument to filter package paths. The provider scans the supplied directory without recursion. The single default encryption GUID is supported. The key is read from stdin. The extractor uses four workers. Check packages.tsv for errors and exclusions. Only packages with generated-class or script markers are candidates. Files under raw preserve CUE4Parse export JSON. Re-run the indexer to regenerate Source and CDO without mounting a PAK. The optional final index argument joins native body candidates from functions.tsv. The current PE mapping assumes a 0x140000000 preferred base. Use matching build inputs.

## Queries

~~~powershell
node plugins/ue-blueprint/query.mjs $output bp_find LoadAllStaticCards
node plugins/ue-blueprint/query.mjs $output bp_callers /Script/kards.KardsGameInstance2:AddStaticCard
node plugins/ue-blueprint/query.mjs $output bp_cdo card_event_aans
node plugins/ue-blueprint/query.mjs $output bp_flow $functionId $goalOffset $startOffset
~~~

Run query.mjs with just the output path for MCP stdio. It exposes bp_find, bp_code, bp_flow, bp_cdo, bp_calls and bp_callers. Use the exact IDs returned by bp_find for function queries. Pass rows.next as cursor when paging, where rows is the tool result. No key is needed for queries. Queries stream TSV indexes and load only requested package trees or CDO chains.

Kismet labels are bytecode offsets, separate from file offsets and PE VAs. push_flow and resume_flow preserve the VM continuation semantics. The CFG traversal explores both branch outcomes with a bounded stack. Unknown computed jumps stop the path. Paths show structural reachability. The output is pseudocode with VM temporaries, placeholders for signatures and serialized constants.

The native index distinguishes reflected symbols, native wrappers and body candidates. Overrides model potential dispatch. Virtual receivers are inferred from property metadata. Callback and subscription candidates use local delegate assignments and can be ambiguous at joins. Bindings alone cannot prove runtime execution. CDO reads merge the nearest serialized Blueprint property by name and report the unresolved parent. They do not execute constructors or infer unobserved native defaults.
