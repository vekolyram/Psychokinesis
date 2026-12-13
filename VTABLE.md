# 从接收者验证 UE 实例虚表

以下地址来自 2026-12-12 的本地 KARDS jmap 和匹配的 x64 PE。不同构建需要重新定位。

## 手工复核 GetCardIfLoaded

1. 从包装入口 0x144b5e450 跟到 native 0x144b499b0。在 0x144b49a52 的间接调用前，rax 取自 [rcx]，调用操作数为 [rax+0x308]。检查加载表指针和调用时的接收者都来自 self。按 8 字节指针换算得到槽 97。
2. KardsAssetManager 和 BaseCardObject 的 vtable 均为 0x7ff765015480，这是类对象的表。按实例分派时读取 instance_vtable，再按需读取对应的 vtables 条目。地址换算为 dump VA 减 0x7ff75df10000 加 0x140000000。
3. 分别检查派生类、父类表项是否落在 PE 只读非执行区，读取槽指针并与 dump 换算后的地址比较，核对目标可执行。

| 类 | 实例表 PE VA | 槽 97 地址 | 目标 |
| --- | --- | --- | --- |
| KardsAssetManager | 0x147e816b0 | 0x147e819b8 | 0x14398e390 |
| AssetManager | 0x1479662a8 | 0x1479665b0 | 0x14398e390 |

两处均为 90 E3 98 43 01 00 00 00。静态证据支持同一实现，仍可能由运行时子类覆盖。没有方法名证据时保留地址。

4. 反例在同一函数尾部。[rbx+8] 和 [rbx+0xc] 的原子递减依次检查旧值是否为 1。0x144b49ca0、0x144b49cb4 的槽 0、1 调用接收者来自局部控制块 rbx。形态符合强弱引用清理，不能套用 self 的表，也不足以命名具体析构函数。

## MCP 复现

用当前进程打开的映像及其 jmap 句柄替换占位符。

~~~json
{"name":"ue_vslot","arguments":{"handle":"JMAP","type":"/Script/kards.KardsAssetManager","index":97}}
{"name":"decompile_function","arguments":{"handle":"IMAGE","jmap":"JMAP","va":"0x144b01a00","caller":"0x144af7290","wrapper":"0x144a9bac0","readable":true,"limit":512}}
{"name":"decompile_function","arguments":{"handle":"IMAGE","jmap":"JMAP","va":"0x144af7290","wrapper":"0x144a9bac0","inline_delegate":true,"readable":true,"limit":512}}
~~~

委托展开保留子函数作用域及独立返回。布尔合并只覆盖两路常量汇合后经 AL 写回的受限模式。清理推断要求步长 16 的元素循环和外层重复调用相同释放候选，inferred 注释保留原地址。不能据此断言完整的 C++ 构造和所有权关系。

## 手工解释 sub_144b01a00

该函数没有间接调用。调用点给出输出参数 canIt，调用者未消费返回值。jmap 将偏移 0x50c 识别为 FName 字段 customName1。0x1470ba174 存放 UTF-16 分号。循环逐个检查 16 字节元素，先比较长度，再调用 0x141215e00。比较器的 ASCII 表位于 0x1470ba830，A–Z 与 a–z 的 26 对值逐对相等。因此推测它在分号分隔的名称中匹配完整词条，ASCII 字母忽略大小写。未验证通用 Unicode 大小写折叠。
