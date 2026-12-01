# PROCEXP152-OOB-Read

A Windows x64 proof of concept for studying a **limited out-of-bounds kernel memory read** in Process Explorer’s `PROCEXP152` driver.

The program sends IOCTL `0x83350024` to the driver and records the results of reads at several positions around each loaded kernel image. It also includes two experimental integer-wraparound probes. It is a user-mode console application written in C.

Research by **Mehrshad Afzal — [WinSysCall](https://winsyscall.com/)**.

## Research scope

The original research tested **Process Explorer 17.09 and 17.12**. These are application versions; the results do not cover every driver binary named `PROCEXP152`, or establish the behavior of earlier or later releases.

The confirmed result was a 256-byte read starting 16 bytes before the end of the `ntoskrnl` image. All returned bytes matched an independent WinDbg dump, including **240 bytes outside the recorded image boundary**. A request starting exactly at that boundary returned zeros.

The practical impact was assessed as **very low**: the test ran in a privileged local context and exposed a small amount of adjacent data. It did not demonstrate unrestricted kernel memory access, credential disclosure, privilege escalation, code execution, or a Secure Kernel/VBS bypass. The tested operation provides no write capability.

| Item | Value |
| --- | --- |
| Tested Process Explorer versions | `17.09`, `17.12` |
| Documented test architecture | Windows x64 |
| Device path | `\\.\PROCEXP152` |
| IOCTL | `0x83350024` |
| Input size | `0x10` bytes: two `uint64_t` fields |
| Confirmed out-of-image portion | `0xF0` bytes / 240 bytes in the recorded T6 test |
| MSRC case | `VULN-268998` |

The debugger-verified image-boundary result and the experimental T7/T8 probes are separate. The latter do not establish an additional vulnerability or a successful kernel-stack read.

## Requirements

- A Windows x64 test system; a VM is appropriate for these experimental driver probes.
- A tested Process Explorer version with its `\\.\PROCEXP152` device already available and accessible.
- An elevated local session for reproducing the original privilege context.
- Visual Studio 2022 or Build Tools with the **Desktop development with C++** workload, **MSVC v143**, and a Windows SDK. The project targets SDK version `10.0`.
- WinDbg with access to the test system’s kernel memory if you want to independently verify returned data.

The PoC does not install, extract, or start a driver. It opens an existing device. The project builds a user-mode executable and does not require a separate driver build or the WDK.

The current program runs the experimental T7 and T8 probes automatically after the module tests. There is no command-line switch to skip them.

## Build

Clone the repository:

```bat
git clone https://github.com/mehrshadmollaafzal/PROCEXP152-OOB-Read.git
cd PROCEXP152-OOB-Read
```

Open `KernelMemoryReadWithProcessExp.sln` in Visual Studio, select **Release | x64**, and build the solution.

Alternatively, from a Visual Studio developer command prompt at the repository root:

```bat
msbuild KernelMemoryReadWithProcessExp.sln /m /p:Configuration=Release /p:Platform=x64
```

With the solution’s default output settings, the executable is:

```text
x64\Release\KernelMemoryReadWithProcessExp.exe
```

The solution also contains x86 configurations, but the documented research is for x64. Their presence does not establish tested x86 support.

Build configuration: [project file](KernelMemoryReadWithProcessExp/KernelMemoryReadWithProcessExp.vcxproj). Microsoft documents the [C++ build environment](https://learn.microsoft.com/en-us/cpp/build/building-on-the-command-line?view=msvc-170) and [MSBuild configuration/platform options](https://learn.microsoft.com/en-us/cpp/build/walkthrough-using-msbuild-to-create-a-visual-cpp-project?view=msvc-170).

## Run

Start the appropriate Process Explorer version as administrator and ensure its driver device is available. Keep Process Explorer running, then execute the PoC from an elevated terminal at the repository root:

```bat
.\x64\Release\KernelMemoryReadWithProcessExp.exe
```

To capture a run in a text file:

```bat
.\x64\Release\KernelMemoryReadWithProcessExp.exe > procexp152-results.txt 2>&1
```

There are **no command-line arguments or interactive prompts**. The program tests all modules returned by its enumeration routine; addresses and lengths are defined in the source.

### What happens during a run

1. `EnableSeDebug` attempts to enable `SeDebugPrivilege`. If it fails, the program reports the failure and continues to test device access.
2. `CreateFileW` opens `\\.\PROCEXP152` for read/write access.
3. `OpenThread` obtains a real handle to the current thread with `THREAD_QUERY_LIMITED_INFORMATION` access.
4. `GetKernelImageInfo` dynamically resolves `NtQuerySystemInformation` from `ntdll.dll` and enumerates modules using information class `11`.
5. `LocationMemoryRead` runs the image-boundary tests for each module.
6. `TestKernelStackWraparound` runs the two experimental probes once, after the module pass.

Implementation: [main.c](KernelMemoryReadWithProcessExp/main.c).

## Test cases

`ImageEnd` is calculated as `ImageBase + ImageSize` and is the exclusive end of the image.

| Test | Source address | Requested length | Purpose |
| --- | --- | --- | --- |
| T1 | `ImageBase` | `0x02` | Read the image header; an MZ signature is `4D 5A` |
| T2 | `ImageBase + 0x1000` | `0x40` | Sample an address inside a typical image |
| T3 | `ImageEnd - 0x20` | `0x20` | Read the final 32 bytes inside the image |
| T4 | `ImageEnd` | `0x20` | Start exactly at the image boundary |
| T5 | `ImageEnd + 0x20` | `0x40` | Start beyond the image boundary |
| T6 | `ImageEnd - 0x10` | `0x100` | Start inside the image and request 240 bytes beyond its end |
| T7 | `0xFFFFFFFFFFFFFFF0` | `0x08` | Experimental control without unsigned wraparound |
| T8 | `0xFFFFFFFFFFFFFFF0` | `0x20` | Experimental candidate whose computed end wraps to `0x10` |

T1–T6 run for each enumerated module. T3 and T6 are skipped when `ImageSize < 0x20`. T7 and T8 run once per program execution, assuming execution reaches that stage. Their local arithmetic check does not validate what the driver subsequently reads.

### Request format

[Header.h](KernelMemoryReadWithProcessExp/Header.h) defines the input as:

```c
typedef struct _DEVICE_INPUT_BUFFER {
    uint64_t ThreadHandle;
    uint64_t Address;
} DEVICE_INPUT_BUFFER;
```

The read length is passed as the **output-buffer size** to `DeviceIoControl`; it is not a third input field. Before each request, the PoC fills its output buffer with `0x99`.

## The confirmed boundary read

The analyzed module-validation path checks that the starting address is inside a loaded image, but does not require the complete requested range to stay inside it. The computed read end is compared with the image base instead of being bounded by the image end.

In the recorded `ntoskrnl` test:

| Value | Recorded address or size |
| --- | --- |
| Image base | `FFFFF80736200000` |
| Image size | `0x01046000` |
| Exclusive image end | `FFFFF80737246000` |
| T6 source | `FFFFF80737245FF0` |
| Requested and returned length | `0x100` bytes |
| Bytes beyond the image | `0x100 - 0x10 = 0xF0` / 240 bytes |

The first two rows of the returned buffer were:

```text
FFFFF80737245FF0  64 00 74 00 63 00 5C 00-6D 00 73 00 64 00 74 00
FFFFF80737246000  75 00 73 00 74 00 65 00-72 00 20 00 72 00 65 00
```

The second row begins outside the image. The complete 256-byte output matched a WinDbg dump. These addresses belong to the original research run and will vary with the system and boot session; they are not hard-coded by the module tests.

## Interpreting the output

Each request prints its source address, requested length, thread handle, `DeviceIoControl` status, and returned byte count. A successful request with a nonzero returned length is followed by a hex dump.

**A successful IOCTL and a full byte count do not prove a memory disclosure.** In the analyzed driver, zeros may be actual memory contents, replacements for invalid source bytes, or the result of a rejected range. Nonzero output also needs an independent comparison before it can be treated as verified source memory.

For a fresh T6 result, confirm the image bounds and compare the output against a debugger dump. For `ntoskrnl`, useful WinDbg commands are:

```text
lmvm nt
!dh nt -f
db <address-printed-for-T6> L100
```

Replace the placeholder with the full address from your run; `L100` requests `0x100` bytes. The PoC does not perform this comparison automatically.

### Current implementation notes

- **Exit code zero is not an aggregate test pass.** Individual IOCTL failures are not propagated by the test routines. `GetKernelImageInfo` can also return success after a failed module-query status. Inspect the per-request output instead of relying on `Tests completed`.
- The module summary prints its 64-bit `End` value with `%08lx`, which can truncate the displayed address. Use the full-width per-test address and independently confirmed image bounds.
- The T6 source comment mentions `0x90` out-of-range bytes. The actual arguments request **`0xF0` / 240 bytes** beyond the image end.
- The module-enumeration retry loop does not free earlier buffers before allocating again. This is a limitation of the current harness.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Device cannot be opened | Confirm that the expected Process Explorer driver is running and exposes `\\.\PROCEXP152`; check the reported Windows error and the caller’s access rights |
| `ERROR_NOT_ALL_ASSIGNED` | The current token does not contain `SeDebugPrivilege`; the code cannot add a missing privilege and continues anyway |
| All-zero output | Check the exact test address and compare with WinDbg; zeros alone do not establish the reason |
| `Tests completed` but no useful module results | Check the privilege/device messages and whether module enumeration produced a module list |
| MSBuild cannot find `v143` or the SDK | Install the project’s required C++ build components using the Visual Studio Installer |

Microsoft’s [AdjustTokenPrivileges documentation](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges) explains the distinction between enabling an existing privilege and adding a new one.

## Disclosure

| Date | Event |
| --- | --- |
| November 18, 2026 | MSRC acknowledged the report as `VULN-268998` |
| November 21, 2026, Tehran time | MSRC’s response was received: the reported behavior did not meet Microsoft’s criteria for a security vulnerability requiring servicing |

The response did not provide a specific technical reason, CVE, or severity, and did not explicitly approve or object to publication. The **very-low-impact** assessment is the researcher’s assessment; MSRC’s statement concerns its servicing criteria.

## Repository layout

| File | Purpose |
| --- | --- |
| [KernelMemoryReadWithProcessExp.sln](KernelMemoryReadWithProcessExp.sln) | Visual Studio solution |
| [main.c](KernelMemoryReadWithProcessExp/main.c) | Privilege setup, device access, module enumeration, T1–T8, and hex output |
| [Header.h](KernelMemoryReadWithProcessExp/Header.h) | Device/IOCTL constants and request/module structures |
| [Prototype.h](KernelMemoryReadWithProcessExp/Prototype.h) | Function declarations and the native API function-pointer type |
| [KernelMemoryReadWithProcessExp.vcxproj](KernelMemoryReadWithProcessExp/KernelMemoryReadWithProcessExp.vcxproj) | Build configurations and toolset selection |

The checked-in `x64` directories also contain build outputs and intermediate files. The instructions above describe building the executable from source.

## References

- [Process Explorer — Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer)
- [Microsoft C++ build environment](https://learn.microsoft.com/en-us/cpp/build/building-on-the-command-line?view=msvc-170)
- [MSBuild C++ walkthrough](https://learn.microsoft.com/en-us/cpp/build/walkthrough-using-msbuild-to-create-a-visual-cpp-project?view=msvc-170)
- [AdjustTokenPrivileges](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges)

The official Process Explorer download may differ from the versions tested in this research. It should not be treated as evidence that a newer release has the same behavior.
