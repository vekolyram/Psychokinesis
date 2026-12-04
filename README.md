# Psychokinesis

Psychokinesis is a performance-first reverse-engineering MCP server. It uses
B2R2 as the F# binary-analysis backend and exposes a small C# JSON-RPC/MCP
surface over stdio. Analysis is addressed by opaque handles so an AI client can
load only the slices it needs and explicitly unload cold state.

## Design

- **C# host**: one long-lived process, request/response JSON-RPC over stdin/stdout.
- **F# engine**: B2R2 parsing/lifting façade, lightweight symbolic pruning, and
  Unreal Engine reflection import adapted from `jmap/ue_binja`.
- **Storage**: an in-memory hot cache with a FASTER-compatible store boundary;
  cold, important results are serialized to disk and reopened by handle.
- **Plugins**: manifest-based plugins with a managed `IReversePlugin` contract.

This repository is an initial vertical slice. It deliberately keeps the MCP
protocol dependency-free and leaves the B2R2 API behind a narrow adapter so the
backend can be upgraded without changing the wire protocol.

## Build

```powershell
dotnet build Psychokinesis.sln
dotnet run --project src/Psychokinesis.Host
```

The host currently exposes `tools/list`, `analysis/open`,
`analysis/disassemble`, `analysis/summary`, `analysis/unload`, and
`plugin/ue-jmap/import` methods.

