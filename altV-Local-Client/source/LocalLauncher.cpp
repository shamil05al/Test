#define UNICODE
#define _UNICODE
#include <windows.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>
#include <string>
#include <stdexcept>
#include <cstring>
#include "cache_settings.h"
#include "cache_settings.h"
namespace fs=std::filesystem;
static std::ofstream logFile;
static void log(const std::string& s) { std::cout<<s<<std::endl;logFile<<s<<std::endl; }
static void fail(const char* s) {throw std::runtime_error(std::string(s)+" (Windows="+std::to_string(GetLastError())+")");}
struct Handle {HANDLE h{};explicit Handle(HANDLE v=nullptr):h(v){}~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}operator HANDLE()const{return h;}Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;};
static std::string utf8(const std::wstring& s) {
 int n=WideCharToMultiByte(CP_UTF8,0,s.data(),(int)s.size(),nullptr,0,nullptr,nullptr);
 std::string r(n,0);WideCharToMultiByte(CP_UTF8,0,s.data(),(int)s.size(),r.data(),n,nullptr,nullptr);return r;
}
static std::wstring setting(const fs::path& ini,const wchar_t* section,const wchar_t* key,const wchar_t* fallback) {
 WCHAR b[32768];GetPrivateProfileStringW(section,key,fallback,b,32768,ini.c_str());return b;
}
static std::string hash(const fs::path& path) {
 BCRYPT_ALG_HANDLE alg{};BCRYPT_HASH_HANDLE h{};DWORD objectSize=0,n=0;BYTE digest[32];
 if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)fail("SHA256 provider");
 BCryptGetProperty(alg,BCRYPT_OBJECT_LENGTH,(PUCHAR)&objectSize,4,&n,0);std::vector<BYTE> object(objectSize);
 if(BCryptCreateHash(alg,&h,object.data(),objectSize,nullptr,0,0)<0)fail("SHA256 init");
 std::ifstream in(path,std::ios::binary);if(!in)fail("Cannot read required file");std::vector<char> buf(1024*1024);
 while(in) {in.read(buf.data(),buf.size());if(in.gcount())BCryptHashData(h,(PUCHAR)buf.data(),(ULONG)in.gcount(),0);}
 if(!in.eof())fail("File read failed");BCryptFinishHash(h,digest,32,0);BCryptDestroyHash(h);BCryptCloseAlgorithmProvider(alg,0);
 const char* hex="0123456789abcdef";std::string r;for(BYTE b:digest){r+=hex[b>>4];r+=hex[b&15];}return r;
}
static std::vector<BYTE> bytes(const fs::path& p) {
 std::ifstream in(p,std::ios::binary|std::ios::ate);if(!in)fail("Cannot open PE image");
 auto size=in.tellg();if(size<=0)fail("Invalid PE size");std::vector<BYTE> b((size_t)size);in.seekg(0);in.read((char*)b.data(),b.size());if(!in)fail("Cannot read PE image");return b;
}
static DWORD exportRva(const fs::path& path,const char* wanted) {
 auto b=bytes(path);auto dos=(IMAGE_DOS_HEADER*)b.data();auto nt=(IMAGE_NT_HEADERS64*)(b.data()+dos->e_lfanew);
 auto offset=[&](DWORD rva)->BYTE*{auto sec=IMAGE_FIRST_SECTION(nt);for(int i=0;i<nt->FileHeader.NumberOfSections;++i)if(rva>=sec[i].VirtualAddress&&rva-sec[i].VirtualAddress<sec[i].SizeOfRawData)return b.data()+sec[i].PointerToRawData+rva-sec[i].VirtualAddress;fail("PE RVA");return nullptr;};
 auto ex=(IMAGE_EXPORT_DIRECTORY*)offset(nt->OptionalHeader.DataDirectory[0].VirtualAddress);
 auto names=(DWORD*)offset(ex->AddressOfNames);auto ord=(WORD*)offset(ex->AddressOfNameOrdinals);auto funcs=(DWORD*)offset(ex->AddressOfFunctions);
 for(DWORD i=0;i<ex->NumberOfNames;++i)if(!strcmp((char*)offset(names[i]),wanted))return funcs[ord[i]];
 fail("Client Start export missing");return 0;
}
static ULONG_PTR module(DWORD pid,const std::wstring& name) {
 Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid));
 if(snap.h==INVALID_HANDLE_VALUE)return 0;MODULEENTRY32W e{sizeof(e)};
 if(Module32FirstW(snap,&e))do{if(!_wcsicmp(e.szModule,name.c_str()))return (ULONG_PTR)e.modBaseAddr;}while(Module32NextW(snap,&e));return 0;
}
static LPTHREAD_START_ROUTINE remoteApi(DWORD pid,const char* name) {
 auto address=GetProcAddress(GetModuleHandleW(L"kernel32.dll"),name);HMODULE owner{};
 if(!address||!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,(LPCWSTR)address,&owner))fail("System API");
 WCHAR path[32768];GetModuleFileNameW(owner,path,32768);auto remote=module(pid,fs::path(path).filename().wstring());
 // Before first-thread initialization the module list does not yet exist.
 // Windows system DLLs use the same boot-time ASLR mapping in local processes.
 if(!remote)return (LPTHREAD_START_ROUTINE)address;
 return (LPTHREAD_START_ROUTINE)(remote+(ULONG_PTR)address-(ULONG_PTR)owner);
}
static DWORD call(HANDLE process,LPTHREAD_START_ROUTINE fn,void* arg) {
 Handle thread(CreateRemoteThread(process,nullptr,0,fn,arg,0,nullptr));if(!thread.h)fail("Create initialization thread");
 DWORD status=WaitForSingleObject(thread,30000),code=0;
 if(status!=WAIT_OBJECT_0)fail("Initialization timed out");if(!GetExitCodeThread(thread,&code))fail("Read initialization result");return code;
}
static void* allocate(HANDLE process,const void* data,size_t size) {
 auto mem=VirtualAllocEx(process,nullptr,size,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!mem)fail("Allocate initialization memory");SIZE_T n=0;
 if(!WriteProcessMemory(process,mem,data,size,&n)||n!=size)fail("Write initialization parameters");return mem;
}
static DWORD callText(HANDLE process,DWORD pid,const char* api,const std::wstring& text) {
 auto mem=allocate(process,text.c_str(),(text.size()+1)*2);auto result=call(process,remoteApi(pid,api),mem);VirtualFreeEx(process,mem,0,MEM_RELEASE);return result;
}
static bool gameRunning() {
 Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));PROCESSENTRY32W e{sizeof(e)};
 if(Process32FirstW(snap,&e))do{if(!_wcsicmp(e.szExeFile,L"GTA5.exe"))return true;}while(Process32NextW(snap,&e));return false;
}
int wmain(int argc,wchar_t** argv) {
 HANDLE ownChild=nullptr,ownPlay=nullptr;bool success=false;
 try {
  WCHAR self[32768];GetModuleFileNameW(nullptr,self,32768);fs::path root=fs::path(self).parent_path();
  fs::create_directories(root/L"logs");logFile.open(root/L"logs"/L"bootstrap.log",std::ios::app);
  log("Local alt:V client 1.0 / alt:V 16.4.39");
  fs::path ini=root/L"settings.ini",game=setting(ini,L"Game",L"Path",L"");
  auto server=utf8(setting(ini,L"Server",L"Address",L"127.0.0.1:7796"));auto nick=setting(ini,L"Player",L"Name",L"Player");
  if(game.empty()||!fs::is_directory(game))throw std::runtime_error("Set Game Path in settings.ini; run Configure-Client.cmd.");
  if(server.empty()||server.size()>255||nick.empty()||nick.size()>31||utf8(root.wstring()).size()>255)throw std::runtime_error("Server/name/path is too long or empty.");
  if(hash(root/L"altv-client.dll")!="9576d210984f3849874d4fc902f7b3073f7f9c02804d3ff6dc3fe9aa53497080")throw std::runtime_error("Unsupported alt:V DLL version.");
  if(hash(game/L"GTA5.exe")!="8c2c3f768b87f060d678d9e175842aa20449cf5bc164c630692a494eb353d472")throw std::runtime_error("This local launcher requires the tested GTA 3337 executable.");
  if(hash(game/L"PlayGTAV.exe")!="09ad7647ea9b4afca94b33efc9341cacdb248773778620c38f76565e59f383ad")throw std::runtime_error("Unsupported PlayGTAV loader.");
  for(auto p:{root/L"launch_hold.dll",root/L"libs"/L"libce2.dll",game/L"common.rpf",game/L"update"/L"update.rpf"})if(!fs::exists(p))throw std::runtime_error("Required client/game file is missing: "+utf8(p.wstring()));
  DWORD entry=exportRva(root/L"altv-client.dll","?Start@@YAKPEAUStartupArgs@@@Z");
  log("Files and client entry point checked. Server: "+server);
  if(argc>1&&!wcscmp(argv[1],L"--check"))return 0;
  if(gameRunning())throw std::runtime_error("Close the running GTA before starting this client.");
  Handle mutex(CreateMutexW(nullptr,FALSE,L"Local\\LocalAltVDirectBootstrap"));if(GetLastError()==ERROR_ALREADY_EXISTS)throw std::runtime_error("Client startup is already in progress.");
  log("Cache directory: "+configurePortableCache(root));
  log("Cache directory: "+configurePortableCache(root));
  fs::path target=root/L"logs"/(L"child-"+std::to_wstring(GetCurrentProcessId())+L".bin");
  SetEnvironmentVariableW(L"PLAYV_CHILD_FILE",target.c_str());
  std::wstring command=L"\""+(game/L"PlayGTAV.exe").wstring()+L"\" -nobattleye";STARTUPINFOW si{sizeof(si)};PROCESS_INFORMATION pi{};
  if(!CreateProcessW((game/L"PlayGTAV.exe").c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_SUSPENDED,nullptr,game.c_str(),&si,&pi))fail("Start PlayGTAV");
  ownPlay=pi.hProcess;Handle main(pi.hThread);SetEnvironmentVariableW(L"PLAYV_CHILD_FILE",nullptr);
  if(!callText(ownPlay,pi.dwProcessId,"LoadLibraryW",(root/L"launch_hold.dll").wstring()))fail("Load launch helper");
  if(ResumeThread(main)==DWORD(-1))fail("Resume PlayGTAV");
  DWORD gameId=0;for(int i=0;i<150;++i) {std::ifstream f(target,std::ios::binary);if(f.read((char*)&gameId,4)&&gameId)break;Sleep(100);}
  if(!gameId)fail("No GTA child process received");fs::remove(target);
  ownChild=OpenProcess(PROCESS_CREATE_THREAD|PROCESS_QUERY_INFORMATION|PROCESS_VM_OPERATION|PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_TERMINATE,FALSE,gameId);if(!ownChild)fail("Open GTA child");
  WCHAR childPath[32768];DWORD len=32768;if(!QueryFullProcessImageNameW(ownChild,0,childPath,&len))fail("Check GTA child path");
  if(_wcsicmp(childPath,(game/L"GTA5.exe").c_str()))throw std::runtime_error("Unexpected game process; startup stopped.");
  log("Preparing GTA PID "+std::to_string(gameId));
  if(!callText(ownChild,gameId,"SetDllDirectoryW",(root/L"libs").wstring()))fail("Set client library path");
  if(!callText(ownChild,gameId,"LoadLibraryW",(root/L"altv-client.dll").wstring()))fail("Load alt:V client");
  auto client=module(gameId,L"altv-client.dll");if(!client)fail("Find loaded alt:V module");
  BYTE args[0x584]{};memcpy(args+2,server.data(),server.size());memcpy(args+0x202,nick.data(),nick.size()*2);
  auto launcher=utf8(root.wstring());memcpy(args+0x483,launcher.data(),launcher.size());
  void* remote=allocate(ownChild,args,sizeof(args));DWORD result=call(ownChild,(LPTHREAD_START_ROUTINE)(client+entry),remote);VirtualFreeEx(ownChild,remote,0,MEM_RELEASE);
  if(result!=0)throw std::runtime_error("alt:V Start failed: "+std::to_string(result));
  success=true;log("alt:V startup requested. Connection details are in client_*.log.");
 } catch(const std::exception& e) {
  log(std::string("ERROR: ")+e.what());if(ownChild)TerminateProcess(ownChild,1);if(ownPlay)TerminateProcess(ownPlay,1);
  MessageBoxA(nullptr,e.what(),"Local alt:V startup",MB_OK|MB_ICONERROR);
 }
 if(ownChild)CloseHandle(ownChild);if(ownPlay)CloseHandle(ownPlay);return success?0:1;
}
