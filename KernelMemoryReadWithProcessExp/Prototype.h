#pragma once

typedef NTSTATUS(NTAPI* pNtQuerySystemInformation) 
(
    SYSTEM_INFORMATION_CLASS SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

static BOOL TestKernelStackWraparound(HANDLE hDevice, HANDLE hThread);
static void PrintLastError(const char* where);
static BOOL EnableSeDebug(void);
static BOOL KernelMemoryRead(HANDLE hDevice, HANDLE hThread, uint64_t address, DWORD length, const char* testName);
void LocationMemoryRead(HANDLE hDevice, HANDLE hThread, uint64_t imageBaseAddress, uint64_t imageEndAddress, ULONG imageSize);
static BOOL GetKernelImageInfo(HANDLE thread, HANDLE device);
int main();