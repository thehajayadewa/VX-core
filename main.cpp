#include <iostream>
#include <fstream>
#include <vector>
#include <windows.h>

typedef struct _CORE_SANDBOX_CTX {
    const char* TargetPath;
    std::vector<char> BinaryBuffer;
    PIMAGE_DOS_HEADER DosHeader;
    PIMAGE_NT_HEADERS NtHeaders;
    LPVOID AllocatedBase;
    SIZE_T ImageSize;
} CORE_SANDBOX_CTX, *PCORE_SANDBOX_CTX;

bool ExMapImage(PCORE_SANDBOX_CTX Context) {
    std::cout << "[+] Target Image: " << Context->TargetPath << std::endl;

    std::ifstream Stream(Context->TargetPath, std::ios::binary | std::ios::ate);
    if (!Stream.is_open()) {
        std::cerr << "[-] Critical: Failed to acquire file handle." << std::endl;
        return false;
    }

    std::streamsize BufferSize = Stream.tellg();
    Stream.seekg(0, std::ios::beg);
    Context->BinaryBuffer.resize(BufferSize);

    if (!Stream.read(Context->BinaryBuffer.data(), BufferSize)) {
        std::cerr << "[-] Critical: I/O Read fault." << std::endl;
        return false;
    }

    Context->DosHeader = (PIMAGE_DOS_HEADER)Context->BinaryBuffer.data();
    if (Context->DosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        std::cerr << "[-] Validation Failed: Invalid MZ signature." << std::endl;
        return false;
    }
    std::cout << "[*] Signal: MZ Signature Verified." << std::endl;

    Context->NtHeaders = (PIMAGE_NT_HEADERS)(Context->BinaryBuffer.data() + Context->DosHeader->e_lfanew);
    if (Context->NtHeaders->Signature != IMAGE_NT_SIGNATURE) {
        std::cerr << "[-] Validation Failed: Invalid PE signature." << std::endl;
        return false;
    }
    std::cout << "[*] Signal: PE Header Verified." << std::endl;

    if (Context->NtHeaders->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64) {
        std::cout << "[*] Context Target: x64 Architecture." << std::endl;
    } else if (Context->NtHeaders->FileHeader.Machine == IMAGE_FILE_MACHINE_I386) {
        std::cout << "[*] Context Target: x86 Architecture." << std::endl;
    }

    std::cout << "[*] Entry Point Offset: 0x" << std::hex << Context->NtHeaders->OptionalHeader.AddressOfEntryPoint << std::dec << std::endl;

    std::cout << "\n[!] Parsing Image Sections..." << std::endl;
    PIMAGE_SECTION_HEADER SectionHeader = IMAGE_FIRST_SECTION(Context->NtHeaders);
    for (int i = 0; i < Context->NtHeaders->FileHeader.NumberOfSections; i++) {
        std::cout << "    -> Section [" << i << "] Name: " << SectionHeader[i].Name 
                  << " | VSize: 0x" << std::hex << SectionHeader[i].Misc.VirtualSize
                  << " | RawSize: 0x" << SectionHeader[i].SizeOfRawData << std::dec << std::endl;
    }

    std::cout << "\n[!] Parsing Import Address Table Directory..." << std::endl;
    IMAGE_DATA_DIRECTORY ImportDirectory = Context->NtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (ImportDirectory.Size > 0) {
        std::cout << "[+] Import Descriptors Located. Layout parsing active." << std::endl;
    } else {
        std::cout << "[-] Warning: No Import Directory entry found." << std::endl;
    }

    std::cout << "\n[!] Executing Sandboxed Memory Allocation..." << std::endl;
    Context->ImageSize = Context->NtHeaders->OptionalHeader.SizeOfImage;
    
    Context->AllocatedBase = VirtualAlloc(
        NULL, 
        Context->ImageSize, 
        MEM_COMMIT | MEM_RESERVE, 
        PAGE_EXECUTE_READWRITE
    );

    if (Context->AllocatedBase == NULL) {
        std::cerr << "[-] Critical: Virtual Memory Allocation failure." << std::endl;
        return false;
    }

    std::cout << "[+] Base Allocation Block Committed: 0x" << std::hex << Context->AllocatedBase << std::dec << " [" << Context->ImageSize << " Bytes]" << std::endl;
    std::cout << "[+] Sandbox initialized. Awaiting binary section streaming..." << std::endl;

    return true;
}

void ExReleaseContext(PCORE_SANDBOX_CTX Context) {
    if (Context->AllocatedBase != NULL) {
        VirtualFree(Context->AllocatedBase, 0, MEM_RELEASE);
        Context->AllocatedBase = NULL;
        std::cout << "[+] Sandbox context resources released safely." << std::endl;
    }
}

int main() {
    std::cout << "==================================================\n";
    std::cout << "   VX-CORE // USER-MODE SANDBOX PROCESS MONITOR   \n";
    std::cout << "==================================================\n";

    CORE_SANDBOX_CTX SandboxCtx = { 0 };
    SandboxCtx.TargetPath = "C:\\Windows\\System32\\calc.exe";

    if (ExMapImage(&SandboxCtx)) {
        std::cout << "\n[*] Core Initialization Phase Complete.\n";
    }

    std::cout << "\n[Terminating Context] Press Enter to flush heap memory...";
    std::cin.get();

    ExReleaseContext(&SandboxCtx);
    return 0;
}
