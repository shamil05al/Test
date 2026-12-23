#define UNICODE
#include <windows.h>
#include <cstring>
using CreateA=BOOL(WINAPI*)(LPCSTR,LPSTR,LPSECURITY_ATTRIBUTES,LPSECURITY_ATTRIBUTES,BOOL,DWORD,LPVOID,LPCSTR,LPSTARTUPINFOA,LPPROCESS_INFORMATION);
static CreateA original;
static WCHAR target[32768];
static BOOL WINAPI heldCreate(LPCSTR app,LPSTR cmd,LPSECURITY_ATTRIBUTES pa,LPSECURITY_ATTRIBUTES ta,BOOL inherit,DWORD flags,LPVOID env,LPCSTR cwd,LPSTARTUPINFOA si,LPPROCESS_INFORMATION pi) {
 BOOL ok=original(app,cmd,pa,ta,inherit,flags|CREATE_SUSPENDED,env,cwd,si,pi);
 if(ok) {
  HANDLE f=CreateFileW(target,GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
  DWORD n=0;BOOL saved=FALSE;
  if(f!=INVALID_HANDLE_VALUE) { saved=WriteFile(f,&pi->dwProcessId,4,&n,nullptr);CloseHandle(f); }
  if(!saved || n!=4) { TerminateProcess(pi->hProcess,1);SetLastError(ERROR_WRITE_FAULT);return FALSE; }
 }
 return ok;
}
BOOL WINAPI DllMain(HMODULE,DWORD reason,LPVOID) {
 if(reason!=DLL_PROCESS_ATTACH)return TRUE;
 DWORD length=GetEnvironmentVariableW(L"PLAYV_CHILD_FILE",target,32768);
 if(!length || length>=32768)return FALSE;
 auto base=(BYTE*)GetModuleHandleW(nullptr);
 auto dos=(IMAGE_DOS_HEADER*)base;auto nt=(IMAGE_NT_HEADERS64*)(base+dos->e_lfanew);
 auto imports=(IMAGE_IMPORT_DESCRIPTOR*)(base+nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
 for(auto imp=imports;imp->Name;++imp) {
  if(!imp->OriginalFirstThunk)continue;
  auto names=(IMAGE_THUNK_DATA64*)(base+imp->OriginalFirstThunk);
  auto slots=(IMAGE_THUNK_DATA64*)(base+imp->FirstThunk);
  for(;names->u1.AddressOfData;++names,++slots) {
   if(IMAGE_SNAP_BY_ORDINAL64(names->u1.Ordinal))continue;
   auto name=(IMAGE_IMPORT_BY_NAME*)(base+names->u1.AddressOfData);
   if(strcmp((char*)name->Name,"CreateProcessA"))continue;
   original=(CreateA)slots->u1.Function;DWORD old=0,unused=0;
   if(!VirtualProtect(&slots->u1.Function,8,PAGE_READWRITE,&old))return FALSE;
   slots->u1.Function=(ULONGLONG)heldCreate;
   VirtualProtect(&slots->u1.Function,8,old,&unused);return TRUE;
  }
 }
 return FALSE;
}
