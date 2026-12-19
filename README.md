# Psychokinesis · 意念力

面向本地 Windows x64 PE 的 stdio MCP 服务。C# 管理映像、执行现场、按需索引和归档，F# 用 B2R2 0.10.1 解码并解释 LowUIR。EXE 和显式选择的 DLL 代码只在 VM 内解释执行。服务不会启动目标 EXE、将目标 DLL 装入宿主进程或将系统调用传给宿主。

## 启动

需要 .NET 10 SDK。从仓库根目录构建。

```powershell
dotnet build Psychokinesis.slnx -c Release
dotnet src/Psychokinesis.Host/bin/Release/net10.0/Psychokinesis.Host.dll
```

在 MCP 客户端配置中替换 DLL 的绝对路径。启动后 stdin/stdout 使用逐行 JSON-RPC。工具返回的第一个 text 内容块是 JSON，业务失败时 isError 为 true。

```json
{
  "mcpServers": {
    "psychokinesis": {
      "command": "dotnet",
      "args": ["D:/path/to/Psychokinesis/src/Psychokinesis.Host/bin/Release/net10.0/Psychokinesis.Host.dll"]
    }
  }
}
```

协议版本为 2025-06-18，支持 initialize、notifications/initialized、tools/list、tools/call、ping 和 notifications/cancelled。单个工作队列按顺序修改状态，输入线程独立接收取消。建议用十六进制字符串传 64 位地址、整数值和掩码。size 使用字节，length 指代码范围的字节数。

## 从地址到局部解释

| 工具 | 用法 |
| --- | --- |
| image_open / summary / image_close | 按规范路径复用只读映像。首选基址装载。占用中关闭会列出子句柄。 |
| dll_map / dll_export | 按路径和基址复用 DLL 映像，按符号名或 #序号查询导出。 |
| image_translate / image_read | 文件偏移与 VA 互转、读取映像。虚拟补零区没有文件偏移。 |
| disassemble | 按机器指令长度前进。ir=true 展开 LowUIR。irFrom、irEnd 是本次切片内的半开区间。 |
| decompile | 默认到基本块结束，linear=true 线性继续。寄存器级伪代码会折叠临时量和常规标志更新，精确语义以 IR 为准。 |
| decompile_function | 按可达控制流生成函数伪代码。返回逐行地址、条件、简单循环、调用和未覆盖出口。 |
| ssa | 按需生成 LowUIR 寄存器和内存的定义、使用与 φ 节点，可按 VM 快照裁剪。 |
| cfg | 从入口递归跟随界内的直接分支，返回基本块、伪代码、后继、未解析或越界出口。调用显示在原块，不进入被调函数。 |
| xref | 在给定 VA 与 length 内建立双向索引。省略 target 查看直接跳转、调用、静态内存引用和未解析转移。指定 target 查看该范围内的入引用。 |
| slice_read / unload | 单独读取或释放分析切片。unload 不关闭映像。 |
| resource_list / stats | 分页查看依赖、脏页和内存开销。 |

xref 每次最多扫描 64 KiB，从调用方给定的指令边界开始。相同区间的不同目标共用索引，首次扫描也不提升 IR。先按 next 继续同一页查询，再按 endExclusive 继续下一个范围。遇到坏字节时应提供下一个可信入口。没有命中仅表示已覆盖范围内没有可解析引用。线性扫描不能可靠区分代码与嵌入数据。cfg 适合查看有分支和汇合的局部函数。两者均不恢复未知间接目标。

## 函数级伪代码

先运行 `tests/build-fixture.ps1`，再用 `image_open` 打开 `.local/transform.exe`。把下方的 I 替换成映像句柄。省略 va 时从入口开始。

```json
{"name":"decompile_function","arguments":{"handle":"I","length":4096,"limit":200,"calls":true}}
```

- `code` 是寄存器级伪代码。每一行在 `lineVa` 有一个来源地址，合并条件用消费者地址。保留 x64 寄存器别名、隐式标志和调用约定，`return` 不推测返回类型。未知指令回退到 `asm(...)`。需要精确语义时可对相应地址调用 `disassemble` 并设置 `ir=true`。
- 默认区间为 4096 字节，最多 65536 字节。默认指令数为 128，上限为 512。若 VA 有异常展开记录，以所在记录的末尾进一步限制范围。传入函数内部 VA 时从该处开始。`endExclusive` 表示搜索上界。越界跳转、间接跳转、超时和预算耗尽见 `exits`。单次结果过大时可缩小范围。
- `complete` 仅代表本次控制流遍历没有未覆盖出口。单块回边显示为 do/while，满足单一前驱和共同出口条件的分支显示为 if/else，其他路径保留标签和跳转。
- 按需设置 `calls=true` 查看按目标分组的直接调用点和间接调用点。跳出分析范围且目标为另一个 PE 运行时函数入口的无条件直接跳转，单列在 `calls.tailCandidates` 中，保留原来的 `outside` 出口。是否为尾调用仍需核实。重复调用点不代表实际调用次数，客户端可以按目标地址单独请求切片。
- `features` 是可达代码的静态计数。标量异或、向量异或和清零分别计入 `xor`、`vectorXor` 和 `zero`，`byteXor` 是标量异或的子集。索引读取包含支持的读改写指令。操作共现不足以证明某种算法。函数视图复用解码缓存，无需提升 LowUIR。用 `unload` 释放切片，映像句柄可继续使用。
- `ue_search` 默认按子串匹配。可设置 `token=true` 按分隔符和大小写边界匹配，例如查询 XOR 可以找到 BooleanXOR，同时排除 VertexOrphaned。

### 可读视图与调用现场

`decompile_function` 的 `readable:true` 按需构建 LowUIR SSA。它沿寄存器、标志位和 φ 输入回溯活跃定义，保留访存和调用。存在未覆盖出口时不消除死定义。默认视图仍按指令解码。

- 原生签名：给出 `va`、`jmap` 和 UE 包装入口 `wrapper`。入口共享时另传完整反射路径 `ue_method`。工具检查直接调用边，但包装器也可能调用辅助函数，所以原型只是候选。浮点参数和疑似隐藏返回缓冲区请省略 wrapper。调用中的省略号表示参数列表不完整。`vslot(receiver, index)` 表示 SSA 上的双重指针读取模式，索引按 8 字节槽计算。
- 调用现场：在调用方 `frame_create` 时设置 `observe:true`，再运行 VM。记录随快照分叉，最多 8192 次提交。对调用方或被调方执行 `decompile_function`，传入 `trace` 帧或快照句柄和 `observed_only:true`，仅沿提交过的边解码。可同时传 `semantic:true` 额外获取静态摘要。拒绝截断、人工选边、跳写或未执行的入口。
- `optimization.inherited` 显示进入该函数的已知寄存器。`optimization.transfers` 按调用点报告 RCX、RDX、R8、R9、返回时 RAX、间接槽地址和实际目标。寄存器值不等同于形参，发生冲突或未知时单值留空。`complete` 只描述所选视图。路径视图合并同一地址的多次执行，不代表所有输入，也不保证任意组合的边都一起执行过。

### 栈槽、区域与小函数内联

- 可读视图按入口 RSP 归一化固定栈槽。负偏移记作 local，正偏移记作 home。重叠、索引和动态栈访问保守回退。Memory SSA 对至多 48 个槽分别编号，调用和无法区分的写入使旧版本失效。optimization.memory.reads 给出前 16 个读取的来源版本与可选 VM 地址。regions 统计支配树、后支配树及新的单入口汇合区域。
- decompile_function 的 inline_global:true 需要 jmap 和静态 CFG。每次最多核对 64 个直接目标，遍历映像可执行节的 E8 引用，其他位置的匹配会保守取消唯一性加分。不能排除间接调用、反射或尾跳。匿名叶表达式按化简后成本计费，唯一调用者的多调用点预算 96，唯一调用点预算 192。唯一且有类型证据的丢弃返回值调用可试展开独立作用域，最多试 8 个，接受 1 个。inlineTrials 记录试算成本与决定，ast:true 在 Invoke 位置保留 InlineFrame 及子树。inline_cost 可覆盖预算。
- decompile_function 传入 jmap 和 inline_small:true 后，在调用点替换符合 HIR 成本预算的匿名叶函数。仅支持单累加器、常量、参数别名、简单字段读取和有限整数运算。optimization.summaries 保留调用地址、目标、摘要表达式与内联状态。只传 readable:true 可查看摘要并保留调用。导出名、反射候选和本映像已经通过 wrapper 标注的原生目标均阻止内联。建议先标注已知包装关系，再分析调用者。
- vtable_query 接受映像 handle，可用 va（调用点）、base（表地址）、target（实际目标）过滤并分页。可读分析累积静态候选，observed_only 在读取值与实际跳转一致时追加观测记录。每个映像上限 4096 条，clear:true 清空虚表索引，关闭映像释放索引及原生命名。候选和观测均不会改写静态 CFG。

## 跨函数数据流与 UE 布局

`function_flow` 从映像句柄和 VA 开始，对每个 Win64 调用上下文跟踪 RCX、RDX、R8、R9、栈地址、静态地址和 RAX 返回别名。汇合时只保留各前驱一致的来源。遇到调用先清除易失寄存器，仅在看完所有可达返回路径且结果一致时传播返回别名。寄存器中的值可能没被使用，不能据此推算参数个数。该分析不模拟任意内存、堆别名和间接调用目标。

- `depth` 默认 1，最多 4 层直接调用。`max_functions` 默认 12，最多 32 个上下文。`instructions` 默认 192，最多 512 条指令，按函数计。`limit` 和 `cursor` 控制事件分页。检查 `capped`、`gaps` 和调用点的 `status` 判断覆盖范围。结果切片复用现有归档与卸载接口。
- `function_flow` 和 `decompile_function` 都接受 `jmap` 和 `arg_types`。后者按上述寄存器顺序给出调用方确认的 UE 指针类型路径，空串表示跳过。UE 反射包装入口和原生实现的参数约定可能不同。字段名只在偏移唯一、宽度匹配时标注，取地址操作不要求读取宽度。对象范围内无法确认的偏移显示为 unresolved。
- `ue_layout` 使用 jmap 句柄和完整 `type` 路径，返回继承链、成员相对根对象的字节偏移、位掩码、固定数组长度、越界标记和函数参数角色。默认展开一层内嵌结构体，最多四层。不会展开对象指针和容器元素。用 `offset` 反查层级，按 `fields.next` 继续翻页。非二次幂的对齐值只记录在 rawAlignment 中。
- 函数视图会按 [Windows x64 链式展开信息](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64#chained-unwind-info-structures) 合并连续片段。仅当后续记录的父记录与已接纳的完整三元组相符时合并，单次最多 32 段。非连续片段仍按越界出口报告。

### SSA、UE 类型与执行轨迹

普通反编译仍按指令解码。显式调用 `ssa` 才为该函数生成 LowUIR 定义和使用关系。`instructions` 默认 192，最多 512 条。按 `rows.next` 传入 `cursor` 翻页。`.in` 是函数入口值，φ 的 `incoming` 按前驱块起点索引。所有内存共用一个 MEM 版本链，调用按 Win64 约定保守处理，无法归纳的指令用 opaque 标记并作为屏障。跨页引用需要在同一份图上解析。

`ue-jmap` 通过 `IPseudocodeProvider` 提供唯一绑定的反射函数、字段名和容器解释。`function_flow` 会给出每个上下文的 `registerTypes` 和依据 `hints`。省略 `arg_types` 时可从实例方法推断 this。单个 UObject 值参数要求两条解析路径传入相同栈槽，汇合后重新装入 RDX 并保留 this。显式提供参数类型会关闭这两项自动推断。

`decompile_function` 和 `ssa` 接受 `semantic:true` 与映像对应的 `jmap`，默认检查两层直接调用。16 字节 TArray 可标出 Data、Num、Max。80 字节 TMap/TSet 按返回槽、临时对象转移、复制方向和布局访问交叉检查。对符合模式的无参静态 getter，`semantic.code` 展示返回值摘要，省略包装、清理和分配细节。其余情况可查看 `semantic.evidence` 和低层视图。Ghidra 输出保持独立。

`trace` 接受同一映像的帧或快照句柄。仅对已提交、条件具体、所有观测后继一致的分支保留单边，拒绝截断或使用人工分支假设的轨迹。结果中的 `trace.sites` 列出实际裁剪点。这只代表该次观测，未命中的分支和静态类型依据仍来自原图。省略句柄即可重建完整静态视图。各分析返回独立切片，可用 `unload` 释放。

本地卡牌目录回归使用实际 PE 和匹配的 jmap。运行 `node tests/card-flow.mjs "路径/程序.exe" "路径/反射.jmap"`。可追加输出目录参数，启用下方的 Ghidra 后端并导出原文、布局、SSA 和空表复制与自复制两条 VM 路径。请使用独立目录，同名报告会被覆盖。

## 按需使用 Ghidra

Windows x64 下可以通过 [r2ghidra](https://github.com/radareorg/r2ghidra/releases/tag/6.2.6) 调用 Ghidra 的原生 C++ 反编译器。安装脚本从上游获取插件和 [radare2](https://github.com/radareorg/radare2/releases/tag/6.2.6) 的固定版本，按 SHA-256 校验后仅提取运行所需的组件和 x86 语言文件。本仓库不包含这些二进制文件。

```powershell
./tools/install-ghidra.ps1
node tests/ghidra.mjs
```

先按前文构建服务，并运行 `./tests/build-fixture.ps1` 生成测试样本。安装脚本仅为当前 PowerShell 设置 `PK_GHIDRA_HOME`。从其他客户端启动时，在服务器的 `env` 中将该变量设为安装脚本打印的绝对路径，例如 `D:/path/to/Psychokinesis/.local/ghidra-6.2.6`。只使用自己信任的安装目录。轻量视图无需安装这个后端。

以 `.local/transform.exe` 为例，I 是 `image_open` 返回的映像句柄，G 是 `ghidra_open` 返回的工作进程句柄。每次反编译均返回独立切片 D。

| 工具 | arguments |
| --- | --- |
| ghidra_open | `{"handle":"I"}` |
| ghidra_decompile | `{"handle":"G","limit":200}` |
| ghidra_decompile | `{"handle":"G","signature":["u32","u8*","u32","u8*","u8"]}` |
| summary | `{"handle":"G"}` |
| unload | `{"handle":"D"}` |
| unload | `{"handle":"G"}` |

- 同一映像重复打开会复用工作进程。`summary` 单独报告进程的专用内存、启动次数和请求次数。卸载 G 会结束进程，已生成的切片可独立保存、恢复和卸载。处理超时或管道异常后，下一次请求会重新启动工作进程。
- 服务按 `va`、`length` 和 `limit` 发现可达块。控制流有未覆盖出口时，请用 `decompile_function` 检查原因。服务只把可达机器码写入子进程的匿名内存，保留地址和块间距离，空洞用 `0xCC` 填充。子进程不会打开目标 EXE。全局数据、导入和外部函数体不在映射中，涉及它们的结果需另行核实。可用 `jmap` 为入口附带已绑定的候选名称。
- 可选 `signature` 按返回值、参数的顺序列出已知类型，最多 16 个参数。支持 `i8/i16/i32/i64`、`u8/u16/u32/u64`、`u8*/u16*/u32*/u64*` 和 `ptr`，`void` 仅可用于返回值。仅本次请求生效。`signatureSource` 标记签名来自调用方还是自动推断。缺少调用方上下文时，自动推断可能把有返回值的函数误判为 void。

## 重放一次字段写入

先运行 tests/build-fixture.ps1 生成小型 MSVC 示例。以下表格列出 tools/call 的 name 与 arguments。用返回的句柄替换 I、F、S、A、B。

| 工具 | arguments |
| --- | --- |
| image_open | `{"path":"D:/path/to/Psychokinesis/.local/scenario.exe"}` |
| frame_create | `{"handle":"I","args":["0x200000","3"],"regions":[{"address":"0x200000","size":128}],"inputs":[{"address":"0x200000","size":4,"value":"0"},{"address":"0x200004","size":4,"value":"10"}]}` |
| watch_write | `{"handle":"F","address":"0x200004","size":4}` |
| snapshot_create | `{"handle":"F"}` |
| snapshot_fork（两次） | `{"handle":"S"}` |
| memory_patch | `{"handle":"B","address":"0x200000","value":"1"}` |
| run（分别调用） | `{"handle":"A","timeout_ms":1000}`、`{"handle":"B","timeout_ms":1000}` |
| slice_diff | `{"handle":"A","other":"B"}` |
| resume | `{"handle":"A","event":"上一步 run 返回的 eventId"}` |

A、B 应分别显示 10 → 13、10 → 7。暂停时 memory_read 仍返回 10。resume 只处理这一次写入，之后用 run 继续。skip=true 会跳过本次写入并记录人工干预。修改待写入操作数会撤销当前指令内尚未提交的寄存器变化，旧事件失效。当前指令已产生其他写入或新路径假设时，需要从更早快照重放。要改变先前的分支决策，也应从读取输入之前重放。

- frame_create 支持整数和指针参数，自动准备 Windows x64 栈、影子空间和返回哨兵。未提供的寄存器和映射内存保持未知。未映射访问、代码写、外部副作用及不支持的语义会暂停。
- 仅实现 1–64 位整数表达式和 1、2、4、8 字节访存。没有完整浮点、向量、操作系统或 UE 运行时模型。
- 已知位、定宽常量和区间上下界能证明的条件才会自动选择。SymbolicBranch 时可冻结现场，派生两支并分别给 run 传 choice=true/false。它记录假设与重复条件，不使用 SMT。事件按分支和写入比较，未记录的静默指令不计入公共前缀。
- registers、events 分页查看现场。watch_clear 清空观察点。默认每批 10,000 条 IR、100 ms、符号深度 4。首次 JIT 也消耗时间，超时后可继续。每现场保留前 4096 个事件，之后标记 truncated。

### DLL 虚拟映射

1. 用 `image_open` 打开 EXE，用 `dll_map` 单独打开所需的 AMD64 DLL。省略 `base` 时使用首选基址。若区间冲突，可另选 64 KiB 对齐的基址。重定位仅支持 DIR64，读到对应范围时按基址差修正指针，磁盘文件保持只读。可以用 DLL 句柄直接做反汇编、反编译或 SSA。
2. `dll_export` 使用 DLL 句柄和区分大小写的 `symbol`，也接受 `#62` 这样的十进制序号。直接导出返回 VA，转发导出返回 forwarder。
3. `frame_create` 的 `modules` 传入至多 16 个 DLL 句柄。按文件名匹配导入，帧内的 IAT 指向虚拟导出地址。只在已选模块间解析依赖及转发，最多查找 8 层。模块重名、地址冲突或覆盖栈会被拒绝。未传入 modules 的帧继续使用原有摘要。
4. 在帧上用 `function_summary` 查询调用点，检查 provider 和 guestTarget。显式入口绑定优先，其次是已选 DLL，最后是内置摘要。已选 DLL 的导出无法解析时，已识别的直接 IAT 转移会停在 UnresolvedExport。运行时的跨模块转移会写入 module 事件。可在 EXE 和对应 DLL 上使用同一份 trace 查看伪代码。
5. 快照共享映像和链接关系，写入页按需复制。归档记录模块名、基址和文件 SHA-256。重启后重新映射相同 DLL，把新句柄放在 `restore.modules` 中。释放引用它们的帧、快照和切片后，用 `unload` 或 `image_close` 关闭 DLL。

该映射器不会自动运行 DllMain 或 TLS 回调，不提供 Windows 进程环境、系统 API 或完整 SIMD 模拟。需要初始化的数据仍需调用者提供。可用实际文件回归跨模块调用、断点、重定位与跨进程恢复。

```powershell
node tests/card-dll.mjs "路径/程序.exe" "路径/反射.jmap" "$env:windir/System32/vcruntime140.dll" "输出目录"
```

### 外部函数摘要和执行拦截

`function_summary` 接受映像、执行帧或快照的 `handle` 与 `va`。可以查询 RIP 相对 IAT 调用、跳板以及直接调用该跳板的站点。返回 DLL、导入名、IAT 槽、模型来源和读写约定。支持 PE32+ 普通按名和序号导入，要求原始查找项与地址项一致。延迟加载、已绑定的导入表和寄存器间接调用的静态识别不在此范围内。

内置 CRT 模型支持 `memmove`、`memcpy`、`memset`。RCX 为目标，RDX 为源或填充值，R8 为字节数，RAX 返回目标。单次上限 64 KiB，重叠的 memcpy 会暂停。每个 VM 步骤最多写 8 字节，可能在部分写入后暂停。帧和快照保存摘要游标，写断点可用 resume 提交或跳过。要修改传入内存，请从调用前的快照分叉。已识别但没有模型的导入以 `UnmodeledImport/DLL!symbol` 暂停。

`ISummaryProvider` 提供内置解析接口。MCP 插件可在 `frame_create` 传入 `summaries`，将最多 64 个函数入口 VA 绑定到上述模型或 `return_rcx`。显式绑定优先，适用于已有返回地址的函数入口，仅影响此帧及其后代。使用前需确认实际调用约定与副作用。绑定会替代整个函数体，return_rcx 仅返回 RCX。轨迹会区分 binding 和 crt，并标记跳过的写入。

### SSA 与 VM 交换类型

1. 用 `ssa` 配合 `jmap` 和 `semantic:true`，或显式传入 `arg_types`。输出包含 `inputTypes`、`inputSizes` 和定义类型，支持 64 位寄存器 MOV 与输入类型一致的 φ 节点。
2. 在 `frame_create` 中通过 `ssa` 传入同一映像、同一入口的 SSA 切片句柄。VM 复制静态类型信息，调用方仍需提供参数与内存。切片随后可以卸载。
3. 用 `run` 执行，查看 `events` 中的 summary 事件。目标完整落在唯一已知对象范围内时，事件记录所属类型和相对偏移。该信息只作注释，不能证明实际对象有效。
4. 在包含相应调用点的函数上运行 `ssa` 或 `decompile_function`，把帧或快照句柄传给 `trace`。一致且没有跳写的摘要可标注调用和 RAX 定义。动态推断只在对应视图中使用。

## UE 反射

先 image_open，再以映像句柄和 jmap 文件路径调用 ue_import。导入时只读映射 JSON，逐对象记录文件区间，导入后释放映射，持有只读文件直到 unload。使用 jmap 句柄调用 ue_search、ue_type、ue_fields、ue_functions。ue_fields 传 offset 可以反查基类、数组或相同字节上的多个字段。按名称观察可传以下参数。

```json
{"handle":"F","jmap":"J","type":"/Script/Test.Example","field":"flag","object":"0x200000"}
```

字段偏移来自反射数据，实例地址由场景提供。固定数组用 index，布尔位域仅在对应位可能改变时暂停。函数地址按原基址换算，ue_coverage 可选读取 PE 异常目录并汇总重合情况。ue_type 的 candidateVa 表示换算结果，functionVa 还需要匹配运行时函数起点。叶函数可能没有记录。名称、RVA 和入口重合均不能证明构建一致。静态视图的反射名称只作候选。遇到大量 insideOtherFunctions 时，请避免将这些名称作为确定事实。

## 生命周期与存储

每个进程最多 8 个活动现场，2048 个资源。热解码与 x-ref 索引按估计成本共享 64 MiB。4 KiB 写时复制页按客户地址空间计量，每个现场最多 4096 页，全局最多 16384 个不同页。元数据、私有现场和返回切片另占内存。达到限额时用 resource_list 定位资源，再显式 unload。客户端需要主动释放不再使用的切片。

save 归档现场、快照或分析切片，返回独立 ID。也可 unload 并传 persist=true。首次保存对映像内容计算 SHA-256。Brotli 数据写入并校验后，最后发布清单。重启后 image_open，再 restore 传映像句柄和 id。恢复的现场是只读快照，snapshot_fork 后可继续。映像内容、基址或引擎格式不匹配时拒绝恢复。archive_list、archive_info、archive_delete 管理归档。快照内已解析的字段观察点可独立工作，新名称查询需要重新导入 jmap。

默认目录为本地应用数据下的 Psychokinesis/vault，可用 PK_DATA 指定。持久化依据是磁盘清单和数据块。热目录默认用字典，PK_FASTER=1 改用可按清单重建的 FASTER 索引。两种方式只读取请求的清单。归档含模拟内存，只应从本机可信目录恢复。

## 复现

Node.js 测试仅使用标准库。MSVC 用例需要 Visual Studio 的 x64 C++ 工具。自有样本仅从命令行传入。

```powershell
node tests/smoke.mjs
node tests/limits.mjs
./tests/build-fixture.ps1
node tests/msvc.mjs
node tests/decompiler.mjs
node tests/function-coverage.mjs "路径/程序.exe" "路径/反射.jmap"
node tests/kards.mjs "路径/程序.exe" "路径/反射.jmap"
node tests/bench.mjs
```

function-coverage 对 UE 反射入口去重，逐个生成并卸载函数切片，统计未覆盖出口。每个入口先分析 200 条指令，遇到指令预算限制后再用 512 条复测。该测试使用命令行传入的本地 PE 和匹配的 jmap。

bench 对比 24 个小归档的恢复与查询，另外测量局部分析和空循环。结果含本机 stdio 开销，不能外推大型游戏函数的执行速度。测试用 EXE 只作输入，不运行。
### 多路径 VM 摘要与 HIR

1. 在同一映像、入口和模块配置下用不同输入创建 frame_create（observe:true），分别 run 到 Returned。可以使用帧或快照。每个观测记录最多 8192 次指令提交和 8192 次访存。
2. 调用 vm_paths，传入映像 handle 和 traces 数组（1–16 个句柄）。按地址、读写方向和位宽汇总，含栈和被调用函数。accesses 支持 cursor / limit。allSamples 只表示所选执行都访问过，constant 要求全部值已知且相同。samples.outputs 是前 8 个非栈写事件，非最终内存镜像。callees 显示前 16 个被调入口，每个至多汇总 64 次调用，aliases 用从零开始的 Win64 寄存器参数下标标识观测到的返回别名。模型模拟和手动输入不是原生运行证明。
3. decompile_function 可传 traces、observed_only:true 和目标 va。按路径并集解码，保留冲突边，VM fold 标记部分求值和剪枝。只反映样本，不枚举未提供的输入。拒绝人工选边、跳写、截断和未返回的样本。
4. inline_small:true 按折叠后的表达式成本决定，inline_cost 默认 10，完整静态函数中单调用点目标默认 20，显式值 1–512 优先，单目标扫描上限 48 条指令。命名优先。HIR 语句树保留结构化条件、循环、调用、赋值、返回和跳转，未支持的表达式保留原文。memory.lifetimes 给出静态访问范围、活跃块数与取址后保守的退出点，不代表已证明的 C++ 析构位置。opaque 表示对象类型和大小未确定。虚表名称提示要求同一接收者类型、槽位和唯一已命名目标。

### 自动探索与对象化

在带 observe:true 的初始帧上调用 vm_explore，例如：

    {"name":"vm_explore","arguments":{"handle":"FRAME","index":0,"limit":8,"max_steps":8000,"timeout_ms":3000}}

index 选择 RCX、RDX、R8、R9 中的一个标量（从 0 开始）。从已执行指令的比较、测试、减法立即数生成边界候选，逐个分叉重放。每次最多 16 次尝试，max_steps 针对单次，timeout_ms 限制整批。只对正常返回且未截断的不同执行结果保存快照。将返回的 traces 交给 vm_paths 或带 observed_only:true 的 decompile_function。使用后逐个 unload。remaining 为零只代表候选队列耗尽。该策略不求解多参数约束，不自动分配指针目标。

在真实 UE 包装入口启动的观测帧中，向 decompile_function 同时提供 jmap、trace 和 observed_only:true，可依据已验证的容器传递关系恢复缓冲区与全局对象并重写复制调用。伪代码中的 inferred 是布局和调用行为推断。optimization.ancestry 为实际执行过的虚表调用记录至多四层已返回调用者，每站点最多八个样本。静态候选不会自动获得未经证实的方法名。

### 实例虚表与调用上下文

用 ue_vslot 按类查询实例槽。decompile_function 支持 caller 配合 wrapper 从调用点推断参数，也可在短调用方显式开启 inline_delegate 展开匿名委托。见[实测与判定边界](VTABLE.md)。

### SSA 解构、对象生命周期和循环

调用 ssa 时设 lower 为 true，可以分页检查解构结果。uses 和 defs 是合并后的变量，op 保留原指令供核对。活跃性从后继反向传播，φ 输入只沿对应前驱边读取。无干涉的 φ 输入和完整 64 位 MOV 可共享变量。剩余 parallel 行只在指定的 from → block 边执行，同一行内先读完所有 source，再写 dest。默认仍返回原始 SSA。

decompile_function 的 readable 模式自动尝试以下恢复。可在同一个映像和 jmap 句柄上依次调用，输出用完后 unload 各自的切片。

~~~json
{"name":"decompile_function","arguments":{"handle":"IMAGE","jmap":"JMAP","va":"0x144b01a00","caller":"0x144af7290","wrapper":"0x144a9bac0","readable":true,"limit":512}}
{"name":"decompile_function","arguments":{"handle":"IMAGE","jmap":"JMAP","va":"0x144b17ff0","caller":"0x144af7290","wrapper":"0x144a9bac0","readable":true,"limit":512}}
~~~

- optimization.webs 记录伪代码中合并的通用寄存器变量。部分寄存器写入、隐式操作数、无法确定的调用破坏仍可能保留机器寄存器。
- optimization.objectsOnStack 汇总候选 16 字节 UE 对象、地址传递、构造与释放点。releases.starts 是沿 CFG 到达该处的可能构造或首次传址点。地址逃逸时保守保留到返回。NumMax 表示对 Num 和 Max 的一次合并访问。
- optimization.raii 记录每个候选摘要的证据地址。每个映像最多保存 512 个目标，冲突标记为 ambiguous。先分析含元素清理循环的函数可以给后续函数提供释放函数的语义。直接单独分析第二个函数时可能少一些清理标注。关闭映像即释放摘要，摘要不修改 VM 执行行为。
- features.induction 记录循环头、回边、带符号步长和块数。只旋转初始比较、界限、回边与 SSA 归纳变量相符的单入口循环，内层分支需能化为前向无环区域。遇到不确定的退出边保留 goto。

### 高层伪代码与 VM 语义指纹

完整静态 readable 视图默认开启 high_level，可传 high_level:false 对照底层输出。截断的 CFG 和带 trace 的请求不做这组转换。optimization.rewrites 记录变换位置，features.induction[].range 记录范围表达式。lineVa 给出每行的代表指令，经过合并的行可能对应多个来源。

- 在 SSA 上重建有限深度的整数表达式。只传播纯运算和一致的汇合值。ZF、条件移动和部分 SETcc 模式可恢复为谓词，保留短路求值次序。
- 对 Data / Num、步长和退出后的活跃性进行检查。当前支持 FString 数组及相邻指针和计数字段构成的字节范围。span_u8 是伪代码记法。
- static_once 表示推断的 MSVC 一次性初始化。入口、慢路径和发布路径要引用相同的守卫，辅助函数还要有匹配的 TLS 索引和偏移。初始化体内的副作用保留。
- RAII 块标记临时字符串的使用区间。结束注释记录推断的释放操作及原调用点。原始栈存储保留在外层。复用、多出口或有歧义的清理仍显式展示。
- optimization.fingerprints 记录匿名叶函数的 VM 采样结果。每个候选限制在 56 条静态指令内，每个输入最多执行 2500 个 LowUIR 步骤。每个样本使用私有页和独立寄存器状态。按映像缓存最多 256 个候选。当前可建议 UTF-16 序数比较和 ASCII 大小写不敏感比较的名字。读可写映像数据时放弃命名。采样只用于展示，不会注册为 VM 执行模型或覆写符号。

### 交互分析与类型化 HIR

使用 image_open 返回的映像句柄。hir 按 cursor 和 limit 分页，instructions 控制 CFG 的指令预算。每一页独立生成切片，用完可 unload。行内包括操作码、前缀、操作数类别、宽度、寄存器、索引、比例、位移和 RIP 相对地址。大整数读取 rawHex，避免 JSON 数值损失精度。uses 和 defs 的整数 ID 及 phi 的输入输出仅在同一函数、同一图中有意义。barrier 表示不透明效果。

F# 解码数据只保存枚举与数值，旧接口按需格式化。HIR 通过定义、操作数和控制流构造条件与结构化语句。机器指令回退、部分表达式叶子和最终别名渲染仍保留文本接口。hir 展示结构化前的图，decompile_function 返回高层视图。

~~~jsonl
{"name":"hir","arguments":{"handle":"IMAGE","va":"0x144b17ff0","instructions":256,"limit":32}}
{"name":"trace_up","arguments":{"handle":"IMAGE","va":"0x144b01a00","depth":2,"timeout_ms":5000}}
{"name":"symbol_edit","arguments":{"handle":"IMAGE","va":"0x144b01a00","name":"ContainsName","type":"void"}}
{"name":"symbol_edit","arguments":{"handle":"IMAGE","va":"0x144b01a00","symbol":"arg1","name":"needle","type":"FString*"}}
{"name":"symbol_edit","arguments":{"handle":"IMAGE","va":"0x144b01a00","symbol":"local_28","name":"tokens","type":"TArray<FString>"}}
{"name":"symbol_list","arguments":{"handle":"IMAGE","va":"0x144b01a00"}}
{"name":"symbol_edit","arguments":{"handle":"IMAGE","va":"0x144b01a00","symbol":"arg1","clear":true}}
~~~

- 这些名称和类型是手工标注示例。用 readable:true 查看 optimization.variables，传入原始 id。省略 symbol 可修改函数名及返回类型。缺少 UE 原型时，arg0 到 arg3 依次对应 Windows x64 整数参数寄存器 RCX、RDX、R8、R9，未指定的参数保留 unknown。支持常用整数和指针返回类型。局部类型影响声明和部分对象推断，不会改变 VM 的内存布局。
- 同一映像最多保留 4096 条标注。它们只影响之后的请求，不回写 PE、jmap、已生成切片或持久化快照。关闭映像会清空标注。clear:true 清除该符号的名字及类型。
- 映像 trace_up 按层扫描直接 E8 调用，通过 PE runtime function 范围和入口可达 CFG 校验。结果不覆盖所有间接调用、尾调用或缺少运行时函数表的叶函数。partial 表示预算或图覆盖受限。传 observe 帧或快照可查询实际调用栈，省略 va 查看当前栈，带 va 查看最后一次到达该指令时的栈。
- `itrace` 读取开启 `observe:true` 的帧或快照，按 `step` 返回已提交指令及其下一地址。`modeled:true` 表示该步由模型执行。设置 `memory:true` 时按记录顺序返回内存访问，可通过 `step` 关联指令。两种视图独立使用 `rows.next` 翻页，返回 null 时结束。记录达到容量上限时 `full` 为 true，后续可能缺失。

### 求值依赖与 VM 内存

readable:true 在 optimization.dependencies 中报告当前图内可写全局量的可疑零值读取。对同一地址，若存在覆盖读取宽度且支配读取的写入则跳过该读取。最多返回 24 个地址，每个地址最多列 8 个读取和 8 个候选点。VM 叶函数采样另附 optimization.fingerprints[].dependencies 和 initializers。结果是线索，零值可以合法，address taken 只表示取址。程序不会自动运行找出的初始化函数。

~~~jsonl
{"name":"frame_create","arguments":{"handle":"IMAGE","va":"0x144b18034","observe":true,"regions":[{"address":"0x300000","size":16}]}}
{"name":"run","arguments":{"handle":"FRAME","max_steps":35}}
{"name":"vm_dependencies","arguments":{"handle":"FRAME","resolve":true,"timeout_ms":5000}}
{"name":"trace_up","arguments":{"handle":"FRAME"}}
{"name":"itrace","arguments":{"handle":"FRAME","cursor":0,"limit":64}}
{"name":"itrace","arguments":{"handle":"FRAME","memory":true,"cursor":0,"limit":64}}
{"name":"snapshot_create","arguments":{"handle":"FRAME"}}
{"name":"memory_dump","arguments":{"handle":"SNAPSHOT","address":"0x300000","length":16}}
{"name":"memory_write","arguments":{"handle":"FRAME","address":"0x300000","hex":"01020304"}}
{"name":"memory_dump","arguments":{"handle":"FRAME","address":"0x300000","length":16}}
~~~

vm_dependencies 检查已观测路径上先读后写或从未写入的主映像可写数据。resolve:true 额外扫描候选写入和取址点，默认为关闭。仅适用于 observe:true 的帧及其快照，观察窗口有上限。memory_dump 同时返回 hex 和逐位 knownMask，未知位需单独处理。memory_write 仅允许修改活动帧的可写数据，在写时复制分支上校验整段并提交，失败保留原帧。两条命令单次上限 4096 字节。要从快照修改，先 snapshot_fork。

本节地址仅适用于 2026-12-12 的本地 KARDS 构建。可在 Release 构建后运行 `node tests/interactive.mjs <PE> <jmap>` 复查。仓库不含游戏文件。

### UHT 项目导出

[外部导出插件](plugins/uht-export/README.md) 通过 stdio 复用映像和 jmap 句柄，按原始模块和文件位置组织候选实现、包装器证据及人工复核结果。

### UE Blueprint

[离线插件与 MCP 查询](plugins/ue-blueprint/README.md) 从 UE 5.6 包和 jmap 生成带指令偏移的 Kismet 伪代码、CDO、双向调用索引和可达路径。
