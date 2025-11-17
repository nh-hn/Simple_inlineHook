//
// Created by DELL on 2025/11/12.
//

#include "stdio.h"
#include <android/log.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <sys/mman.h>

#define LOG_TAG "Xz-inlineHook"
#define LOGD(...) ((void)__android_log_print(ANDROID_LOG_DEBUG  , LOG_TAG, __VA_ARGS__))
typedef unsigned long u_long;

u_long GetSoBase(char* soName){
    char filename[64];
    u_long base;
    u_long end;
    pid_t pid = getpid();
    sprintf(filename,"/proc/%d/maps",pid);
    FILE *fp = fopen(filename,"r");
    LOGD("获取maps地址:%d",fp); //没有找到的话，so基址就为1
    while(!feof(fp)){
        char buff[256];
        fgets(buff,sizeof(buff),fp);
        if(strstr(buff,soName)){
            LOGD("匹配行: %s  →  base=0x%lx  end=0x%lx", soName, base, end);
            sscanf(buff,"%lx-%lx",&base,&end);
            return base;
        }
    }
    fclose(fp);
    return 0;
}



void Hook(u_long sp){
    LOGD("HOOK function start");
    u_long strlen_ret_value = *(u_long*)(sp+0x10);
    LOGD("hook done! target function strlen return value is 0x%08lx",strlen_ret_value);
}

void __attribute__((constructor))  Hookinit(){
    //so的加载优先从data/app目录下加载，其次从apk里面解出来
    char* soname = "libdemo.so";
    u_long soBase = GetSoBase(soname);
    LOGD("获取到so基址:0x%lx",soBase);
    u_long fnaddr = soBase + 0x1DCC4;
    LOGD("函数地址:0x%lx",fnaddr);
    extern u_long _trampoline_,_shellcodeAddr_,_shellcodeStart,_shellcodeEnd,hook_main_func,origin_code,hook_finish;
    LOGD("_trampoline_ &=%p  val=0x%lx, _shellcodeAddr_ &=%p  val=0x%lx, _shellcodeStart &=%p  val=0x%lx, _shellcodeEnd &=%p  val=0x%lx, hook_main_func &=%p  val=0x%lx, origin_code &=%p  val=0x%lx, hook_finish &=%p  val=0x%lx",
         &_trampoline_, _trampoline_,
         &_shellcodeAddr_, _shellcodeAddr_,
         &_shellcodeStart, _shellcodeStart,
         &_shellcodeEnd, _shellcodeEnd,
         &hook_main_func, hook_main_func,
         &origin_code, origin_code,
         &hook_finish, hook_finish);
    u_long one = &_shellcodeEnd - &_shellcodeStart; //地址的减法等同于指针的减法，获取的值是两地址之间某类型的元素个数
    u_long shellcodesize = (u_long)&_shellcodeEnd - (u_long)&_shellcodeStart;
    LOGD("ptr_diff (&_shellcodeEnd - &_shellcodeStart) = %ld (units of element)", one);
    LOGD("ptr_diff (_shellcodeEnd - _shellcodeStart) = %ld (units of element)", shellcodesize);
    u_long page_size = getpagesize();
    LOGD("pagesize大小为:0x%lx",page_size);
    //void* mmap(void* start,size_t length,int prot,int flags,int fd,off_t offset);
    u_long mem_shellcode_start = (u_long)mmap(0,page_size,PROT_EXEC | PROT_READ | PROT_WRITE,MAP_ANONYMOUS | MAP_PRIVATE,0,0);
    LOGD("mmap分配内存起始地址为: 0x%lx", mem_shellcode_start);
    memset((void*)mem_shellcode_start,0,page_size);
    memcpy((void*)mem_shellcode_start,(void *)&_shellcodeStart,shellcodesize);
    //获取其他函数的偏移
    u_long hook_main_func_mem = (u_long)&hook_main_func - (u_long)&_shellcodeStart + mem_shellcode_start;
    u_long hook_finish_mem = (u_long)&hook_finish - (u_long)&_shellcodeStart + mem_shellcode_start;
    u_long origin_code_mem = (u_long)&origin_code - (u_long)&_shellcodeStart + mem_shellcode_start;
    //
    LOGD("Main func=0x%lx, fininsh_fun=0x%lx,origin_code_mem=0x%lx",hook_main_func_mem,hook_finish_mem,origin_code_mem);
    LOGD("MainHook %p", Hook);
    *(u_long *) hook_main_func_mem = Hook;
    *(u_long *) hook_finish_mem = fnaddr + 0x10;
    *(u_long *) origin_code_mem = *(u_long *)fnaddr;
    *(u_long *)(origin_code_mem + 8) = *(u_long *)(fnaddr + 8);
    LOGD("成功抵达");
    u_long entry_page_start = (u_long)(fnaddr) & (~(page_size-1));
    mprotect((u_long*)entry_page_start, page_size, PROT_READ | PROT_WRITE | PROT_EXEC);
    *(u_long*)fnaddr = *(u_long*)&_trampoline_;
    *(u_long*)(fnaddr + 8) = mem_shellcode_start;
    LOGD("全部完成替换，请点击测试调用hook");

}
