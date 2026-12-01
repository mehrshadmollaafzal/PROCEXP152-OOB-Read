#pragma once

#define STATUS_INFO_LENGTH_MISMATCH 0xc0000004

#define IOCTL_H4_READ  0x83350024UL
#define DEVICE_PATH    L"\\\\.\\PROCEXP152"




typedef struct _DEVICE_INPUT_BUFFER {
    uint64_t ThreadHandle;
    uint64_t Address;
} DEVICE_INPUT_BUFFER, * PDEVICE_INPUT_BUFFER;

typedef struct _SYSTEM_MODULE_INFORMATION_ENTRY {
    HANDLE Section;
    PVOID  MappedBase;
    PVOID  ImageBase;
    ULONG  ImageSize;
    ULONG  Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    CHAR   FullPathName[256];
} SYSTEM_MODULE_INFORMATION_ENTRY, * PSYSTEM_MODULE_INFORMATION_ENTRY;

typedef struct _SYSTEM_MODULE_INFORMATION {
    ULONG NumberOfModules;
    SYSTEM_MODULE_INFORMATION_ENTRY Modules[1];
} SYSTEM_MODULE_INFORMATION, * PSYSTEM_MODULE_INFORMATION;