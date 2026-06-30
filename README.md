# ProcessHollowing

一个基于 **Windows x64** 的进程镂空（Process Hollowing）技术演示项目，使用 C 语言编写，在 Visual Studio 2022 (v
143) 下编译。

## 概述

**进程镂空** 是一种代码注入技术，其基本原理是：

1. 以 **挂起状态** 创建一个合法进程（如 `notepad.exe`、`svchost.exe` 等）
2. 卸载该进程原始映像（通过 `NtUnmapViewOfSection`）
3. 在目标进程地址空间中分配新的内存
4. 将 Payload PE 文件写入目标进程内存
5. 修复重定位表（如果基址不一致）
6. 修改入口点为 Payload 的 `AddressOfEntryPoint`
7. 恢复线程执行，Payload 在合法进程的上下文中运行

## 项目结构

```
ProcessHollowing/
├── ProcessHollowing.c         # 主源码 — 完整的进程镂空实现
├── ProcessHollowing.sln       # Visual Studio 解决方案文件
├── ProcessHollowing.vcxproj   # Visual Studio 项目文件
├── ProcessHollowing.vcxproj.filters
├── ProcessHollowing.vcxproj.user
├── x64/
│   └── Release/
│       ├── ProcessHollowing.exe  # 已编译的可执行文件
│       └── ProcessHollowing.pdb  # 调试符号文件
└── ProcessHollowing/
    └── x64/Release/              # 中间编译输出
```

## 编译环境

| 项目              | 值                               |
|-------------------|----------------------------------|

| 项目              | 值                               |
|-------------------|----------------------------------|
| 编译器            | MSVC v143 (Visual Studio 2022)   |
| 目标平台          | x64 (AMD64)                      |
| Windows SDK       | 10.0                             |
| 字符集            | Unicode                          |
| 配置              | Release / Debug                  |
| 链接库            | `ntdll.lib`（`NtUnmapViewOfSection`） |

## 使用方法

```cmd
ProcessHollowing.exe <target.exe> <payload.exe>
```

- **target.exe** — 用作"外衣"的合法进程（会被挂起并掏空）
- **payload.exe** — 实际要执行的 PE 文件（必须是 **x64** 架构）

### 示例

```cmd
ProcessHollowing.exe C:\Windows\System32\notepad.exe C:\payload\x64\myapp.exe
```

该命令将：
1. 挂起启动 `notepad.exe`
2. 卸载其原始代码
3. 将 `myapp.exe` 写入 notepad 进程空间
4. 恢复线程，使 `myapp.exe` 在 notepad 进程名下运行

## 实现细节

### 关键函数

| 函数 | 描述 |
|------|------|
| `ReadFileBuf` | 从磁盘读取 Payload 文件到堆内存 |
| `MapImage` | 根据 PE 头将文件映射为内存映像 — 复制节区到 `VirtualAlloc` 分配的内存 |
| `FixReloc` | 修复基址重定位表（支持 `IMAGE_REL_BASED_DIR64` 和 `IMAGE_REL_BASED_HIGHLOW`） |
| `main` | 主流程编排 |

### PE 验证

程序会校验 Payload 的有效性：
- `IMAGE_DOS_SIGNATURE`（`MZ`）
- `IMAGE_NT_SIGNATURE`（`PE\0\0`）
- `IMAGE_FILE_MACHINE_AMD64`（x64 架构）

### 执行流程

```
Read payload → Validate PE → CreateProcess(SUSPENDED) → Read PEB →
NtUnmapViewOfSection → VirtualAllocEx → MapImage → FixReloc →
WriteProcessMemory → Set PEB.ImageBaseAddress → SetThreadContext(Rcx) →
ResumeThread
```

### 内存布局

```
目标进程地址空间：
┌─────────────────────────┐
│    原目标 PE 代码        │  ← NtUnmapViewOfSection 卸载
├─────────────────────────┤
│  新 VirtualAllocEx 分配  │  ← 写入 Payload 映像
│  (尽量在原始基址)        │
├─────────────────────────┤
│  修改 PEB + 0x10        │  ← 更新 ImageBaseAddress
│  修改 CONTEXT.Rcx       │  ← 设置入口点
└─────────────────────────┘
```

## 注意事项

> ⚠️ **免责声明：** 本项目仅供 **学习研究** 使用。进程镂空技术常被恶意软件用于代码注入和隐蔽执行。请勿将其用于
任何非法或未经授权的用途。

- 仅支持 **x64** 架构（`IMAGE_FILE_MACHINE_AMD64`）
- 目标进程和 Payload 必须同为 x64
- 如果目标基址被占用，会自动分配新地址并执行重定位修复
- 失败时进程会被 `TerminateProcess` 清理
- 被镂空的进程与注入的进程都必须同为一个桌面类型，比如同为控制台或者同为桌面窗口...

## 参考
- [我的博客](http://sayble.xyz)
- [Windows PE 格式文档](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [NtUnmapViewOfSection](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ntunmapv
iewofsection)
- [Process Hollowing — Wikipedia](https://en.wikipedia.org/wiki/Code_injection#Process_hollowing)
