/* SPDX-License-Identifier: GPL-3.0-or-later
 * Strict Common V2 Minix filesystem over the canonical V1/V2/V3
 * ON-DISK parser and bounded existing-data writer. Disk format versions
 * are independent of the Common filesystem ABI.
 */
#include "filesystem_partition_provider_v2.h"
#include <infiltratr/filesystem_module_v2.h>
#include <stdatomic.h>

/* Protect shared native session state against concurrent and reentrant
 * operations. Never wait while a host callback is executing: report BUSY
 * instead of risking deadlock or teardown of a live volume. This does not
 * qualify parallel I/O across volumes. */
static atomic_flag v2_operation_gate=ATOMIC_FLAG_INIT;
static int v2_enter_operation(void)
{
    return !atomic_flag_test_and_set_explicit(&v2_operation_gate,memory_order_acquire);
}
static int v2_leave_operation(int rc)
{
    atomic_flag_clear_explicit(&v2_operation_gate,memory_order_release);
    return rc;
}

#include "../native/filesystems/minix/module/minix_module.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* The source-owned engine is per-volume and uses host-neutral I/O.
 * One native shared-object instance owns one active mounted volume. */
static struct {
    uintptr_t generation, active;
    IfsFsHostRuntimeV2 host;
    IfsMinixVolume media;
    uint64_t verified_free_zones;
    uint32_t allocation_hint;
    int write_fault;
    int reloc_state;
    void *reloc_plan;
    uintptr_t reloc_token;
    uint64_t mount_recovered;
} session;
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
typedef struct MinixHandle {
    struct MinixHandle *next;
    uintptr_t token;
    uint32_t inode,flags,index;
    int directory;
} MinixHandle;
static MinixHandle *handles;
static uintptr_t handle_generation;
static int inode_open(uint32_t id)
{
    for(MinixHandle *h=handles;h;h=h->next)if(h->inode==id)return 1;
    return 0;
}
static int mr_mount(void);
static void mr_drop_plan(void);
#endif
/* The native parser's callback is boolean, but Common V2 must preserve
 * transport errors instead of reporting a missing file or corrupt media. */
static int last_read_error = IFS_FS_OK;

static const IfsMinixModule *native(void)
{
    return ifs_minix_native_read_ops();
}
static int host_ok(const IfsFsHostRuntimeV2 *host)
{
    return ifs_fs_host_v2_valid(host) && host->volume_bytes >= 5120u;
}
static int host_read(void *context,uint64_t position,void *data,uint32_t n)
{
    const int rc = ifs_fs_host_read_bytes_v2(
        (const IfsFsHostRuntimeV2 *)context,position,data,n);
    if(rc!=IFS_FS_OK)last_read_error=rc;
    return rc==IFS_FS_OK?0:-1;
}
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
#endif /* !IFS_MINIX_FIRMWARE_BUILD */

static int host_flush(void *context)
{
    const IfsFsHostRuntimeV2 *h=context;
    return host_ok(h) && h->flush && h->flush(h->context)==0 ? 0 : -1;
}
static IfsMinixIo minix_io(const IfsFsHostRuntimeV2 *h)
{
    IfsMinixIo io={host_read,(void *)h,h->volume_bytes};
    return io;
}
static int probe(const IfsFsHostRuntimeV2 *h,uint32_t *variant)
{
    IfsMinixVolume media={0};
    IfsMinixIo io;
    uint8_t superblock[64];
    uint16_t legacy_magic, v3_magic;
    int rc;
    if(!variant)return IFS_FS_INVALID;
    *variant=0u;
    if(!host_ok(h))return IFS_FS_INVALID;
    /* The V1/V2 and V3 Minix superblocks have distinct magic offsets.
     * First inspect the on-disk identity through the V2 host, so absence,
     * corruption and block transport errors are distinguishable. */
    rc=ifs_fs_host_read_bytes_v2(h,1024u,superblock,sizeof(superblock));
    if(rc!=IFS_FS_OK)return rc;
    legacy_magic=(uint16_t)(superblock[16] | ((uint16_t)superblock[17]<<8));
    v3_magic=(uint16_t)(superblock[24] | ((uint16_t)superblock[25]<<8));
    /* This independent provider owns V3 only. Legacy formats must be
     * dispatched to their independently named providers. */
    if(legacy_magic==0x137fu || legacy_magic==0x138fu ||
       legacy_magic==0x2468u || legacy_magic==0x2478u ||
       v3_magic!=0x4d5au)
        return IFS_FS_NOT_FOUND;
    io=minix_io(h);
    last_read_error=IFS_FS_OK;
    if(native()->mount(&media,&io)!=0)
        return last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;
    if(media.version!=3u)return IFS_FS_NOT_FOUND;
    *variant=media.version;
    return IFS_FS_OK;
}
static int guarded_probe(const IfsFsHostRuntimeV2 *h,uint32_t *variant)
{
    if (variant) *variant=0u;
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(probe(h,variant));
}

static int live(void *volume)
{
    return session.active!=0u && (uintptr_t)volume==session.active;
}
/* Count actual unallocated Minix data zones using the authoritative
 * first_data_zone -> zmap bit-1 rule from the native Minix inode reader.
 * Only Common V2 sector-aligned host I/O is used, never a pathname or
 * retired V1 services. A malformed/short bitmap cannot yield free_bytes. */
static int count_free_zones(const IfsMinixVolume *v,
                            const IfsFsHostRuntimeV2 *h,
                            uint64_t *free_zones)
{
    const uint64_t data_zones=(uint64_t)v->zone_count-v->first_data_zone;
    const uint64_t needed_bits=data_zones+1u;
    const uint64_t bitmap_bits=(uint64_t)v->bitmap_zone_blocks *
                                v->block_bytes * 8u;
    const uint64_t map_base=(2u+(uint64_t)v->bitmap_inode_blocks) *
                             v->block_bytes;
    uint64_t free_total=0u;
    if(!h || !free_zones || !v->block_bytes || !v->bitmap_zone_blocks ||
       v->first_data_zone>=v->zone_count || needed_bits>bitmap_bits ||
       map_base>h->volume_bytes ||
       (uint64_t)v->bitmap_zone_blocks*v->block_bytes >
           h->volume_bytes-map_base)
        return IFS_FS_CORRUPT;
    uint8_t *raw=h->allocate(h->context,v->block_bytes);
    if(!raw)return IFS_FS_NO_MEMORY;
    int rc=IFS_FS_OK;
    for(uint32_t group=0u;group<v->bitmap_zone_blocks;++group) {
        uint64_t first=(uint64_t)group*v->block_bytes*8u;
        if(first>=needed_bits)break;
        uint64_t count=needed_bits-first;
        if(count>(uint64_t)v->block_bytes*8u)
            count=(uint64_t)v->block_bytes*8u;
        rc=ifs_fs_host_read_bytes_v2(
            h,map_base+(uint64_t)group*v->block_bytes,
            raw,v->block_bytes);
        if(rc!=IFS_FS_OK)break;
        if(group==0u && !(raw[0]&1u)) {
            rc=IFS_FS_CORRUPT;break; /* reserved zmap bit zero */
        }
        for(uint64_t bit=0u;bit<count;++bit) {
            if(first+bit==0u)continue;
            free_total+=(raw[bit>>3u] &
                (uint8_t)(1u<<(bit&7u)))==0u;
        }
    }
    h->release(h->context,raw);
    if(rc==IFS_FS_OK)*free_zones=free_total;
    return rc;
}
static void describe(IfsFsVolumeInfoV2 *info)
{
    info->structure_bytes=sizeof(*info);
    info->variant=session.media.version;
    info->block_bytes=session.media.block_bytes;
    info->max_name_bytes=session.media.name_bytes;
    info->total_bytes=session.media.volume_bytes;
    /* Only the verified data-zone allocation bitmap is counted. */
    info->free_bytes=session.verified_free_zones*
                     session.media.zone_bytes;
}
static int mount_volume(const IfsFsHostRuntimeV2 *h,void **out,
                        IfsFsVolumeInfoV2 *info)
{
    IfsMinixIo io;
    uint32_t variant;
    int probe_rc;
    if(!out || !info || info->structure_bytes<sizeof(*info) || !host_ok(h))
        return IFS_FS_INVALID;
    *out=NULL;
    if(session.active || session.generation==UINTPTR_MAX)
        return IFS_FS_BUSY;
    probe_rc=probe(h,&variant);
    if(probe_rc!=IFS_FS_OK)return probe_rc;
    /* Preserve the caller's size-versioned V2 prefix without reading
     * optional fields that an earlier host did not allocate. */
    size_t host_bytes=h->structure_bytes<sizeof(session.host) ?
        h->structure_bytes : sizeof(session.host);
    memset(&session.host,0,sizeof(session.host));
    memcpy(&session.host,h,host_bytes);
    session.host.structure_bytes=(uint32_t)host_bytes;
    io=minix_io(&session.host);
    last_read_error=IFS_FS_OK;
    if(native()->mount(&session.media,&io)!=0) {
        const int result=last_read_error!=IFS_FS_OK?
            last_read_error:IFS_FS_CORRUPT;
        memset(&session.host,0,sizeof(session.host));
        memset(&session.media,0,sizeof(session.media));
        return result;
    }
    int bitmap_rc=count_free_zones(&session.media,&session.host,
                                   &session.verified_free_zones);
    if(bitmap_rc!=IFS_FS_OK) {
        memset(&session.host,0,sizeof(session.host));
        memset(&session.media,0,sizeof(session.media));
        session.verified_free_zones=0u;
        return bitmap_rc;
    }
    session.allocation_hint=session.media.first_data_zone+1u;
    session.write_fault=0;
    session.active=++session.generation;
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
    int journal_rc=mr_mount();
    if(journal_rc!=IFS_FS_OK){
        session.active=0u;
        memset(&session.host,0,sizeof(session.host));
        memset(&session.media,0,sizeof(session.media));
        return journal_rc;
    }
#endif
    describe(info);
    *out=(void *)session.active;
    return IFS_FS_OK;
}
static int guarded_mount_volume(const IfsFsHostRuntimeV2 *h,void **out,
                        IfsFsVolumeInfoV2 *info)
{
    if (out) *out=NULL;
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(mount_volume(h,out,info));
}

static int unmount_volume(void *volume)
{
    if(!live(volume))return IFS_FS_INVALID;
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
    if(handles)return IFS_FS_BUSY;
    mr_drop_plan();
#endif
    session.active=0u;
    memset(&session.host,0,sizeof(session.host));
    memset(&session.media,0,sizeof(session.media));
    session.verified_free_zones=0u;
    return IFS_FS_OK;
}
static int guarded_unmount_volume(void *volume)
{
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(unmount_volume(volume));
}

static int volume_query(void *volume,IfsFsVolumeInfoV2 *info)
{
    if(!live(volume)||!info||info->structure_bytes<sizeof(*info))
        return IFS_FS_INVALID;
    describe(info);
    return IFS_FS_OK;
}
static int guarded_volume_query(void *volume,IfsFsVolumeInfoV2 *info)
{
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(volume_query(volume,info));
}

static int volume_sync(void *volume)
{
    if(!live(volume))return IFS_FS_INVALID;
    if(session.host.capabilities & IFS_FS_HOST_READ_ONLY)return IFS_FS_OK;
    return host_flush(&session.host)==0?IFS_FS_OK:IFS_FS_IO_ERROR;
}
static int guarded_volume_sync(void *volume)
{
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(volume_sync(volume));
}


/* Common path arguments are absolute, normalized names. Native link
 * payloads may themselves contain relative paths, dot and dot-dot.
 * Follow intermediate links for ordinary lookup, optionally follow the
 * final link, or reject every link for an explicit NOFOLLOW open. */
static int resolve_mode(const char *path,IfsMinixInode *inode,
                        const char **basename,uint32_t *bytes,int follow_final,int nofollow)
{
    const IfsMinixVolume *v=&session.media;
    if(!session.active||!path||path[0]!='/'||!inode)return IFS_FS_INVALID;
    const char *p=path+1,*last="/";uint32_t lastlen=1;
    size_t length=0;
    while(*p){
        const char *start=p;
        while(*p&&*p!='/'){if(++length>=4095u)return IFS_FS_INVALID;++p;}
        size_t n=(size_t)(p-start);
        if(!n||n>v->name_bytes||(n==1u&&start[0]=='.')||
           (n==2u&&start[0]=='.'&&start[1]=='.'))return IFS_FS_INVALID;
        last=start;lastlen=(uint32_t)n;
        if(*p=='/'){if(++length>=4095u||!*++p)return IFS_FS_INVALID;}
    }
    if(basename)*basename=last;
    if(bytes)*bytes=lastlen;
    if(native()->inode(v,1u,inode))return last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;
    if(!path[1])return IFS_FS_OK;
    p=path+1;
    char *work=NULL;unsigned links=0;int rc=IFS_FS_OK;
    while(*p){
        const char *start=p;
        while(*p&&*p!='/')++p;
        size_t n=(size_t)(p-start);
        int slash=*p=='/';
        if(slash){while(*p=='/')++p;}
        if(!n||n>v->name_bytes){rc=IFS_FS_INVALID;break;}
        if((inode->mode&0xf000u)!=IFS_MINIX_MODE_DIRECTORY){rc=IFS_FS_NOT_FOUND;break;}
        if(n==1u&&start[0]=='.')continue;
        if(n==2u&&start[0]=='.'&&start[1]=='.'&&inode->inode_number==1u)continue;
        IfsMinixDirent dent;IfsMinixInode next;
        int found=native()->lookup(v,inode,start,(uint32_t)n,&dent);
        if(found){rc=found==1?IFS_FS_NOT_FOUND:last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;break;}
        if(native()->inode(v,dent.inode_number,&next)){
            rc=last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;break;
        }
        if((next.mode&0xf000u)==IFS_MINIX_MODE_SYMLINK){
            if(nofollow){rc=IFS_FS_ACCESS;break;}
            if(slash||*p||follow_final){
                if(++links>40u||!next.size_bytes||next.size_bytes>=4096u){
                    rc=IFS_FS_INVALID;break;
                }
                if(!work){work=session.host.allocate(session.host.context,8192u);
                    if(!work){rc=IFS_FS_NO_MEMORY;break;}}
                /* Read the link in the second half, then copy the
                 * remaining suffix after it before overwriting the
                 * previous pending path. Neither buffer aliases media. */
                char *tmp=work+4096;
                if(native()->read(v,&next,0,tmp,next.size_bytes)){
                    rc=last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;break;}
                if(memchr(tmp,0,next.size_bytes)){rc=IFS_FS_CORRUPT;break;}
                size_t rest=0;while(p[rest])++rest;
                size_t extra=slash?1u:0u;
                if(next.size_bytes+extra+rest>=4096u){rc=IFS_FS_INVALID;break;}
                size_t used=next.size_bytes;
                if(slash)tmp[used++]='/';
                memcpy(tmp+used,p,rest+1u);
                memcpy(work,tmp,used+rest+1u);
                p=work;
                if(*p=='/'){
                    if(native()->inode(v,1u,inode)){rc=last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;break;}
                    while(*p=='/')++p;
                }
                continue;
            }
        }
        *inode=next;
        if(slash&&!*p&&(inode->mode&0xf000u)!=IFS_MINIX_MODE_DIRECTORY){rc=IFS_FS_NOT_FOUND;break;}
    }
    if(work)session.host.release(session.host.context,work);
    return rc;
}
static int resolve(const char *path,IfsMinixInode *inode,const char **basename,uint32_t *bytes)
{return resolve_mode(path,inode,basename,bytes,0,0);}
static int resolve_follow(const char *path,IfsMinixInode *inode)
{return resolve_mode(path,inode,NULL,NULL,1,0);}
static int fill(IfsFsEntryV2 *out,const IfsMinixInode *inode,
                const char *name,uint32_t bytes)
{
    uint32_t type;
    if(!out || out->structure_bytes<sizeof(*out) ||
       !out->name || !name)
        return IFS_FS_INVALID;
    out->name_bytes=0u;
    /* An otherwise valid STAT/LIST request needs a larger caller buffer.
     * Return capacity failure without writing a partial name or metadata. */
    if(bytes>=out->name_capacity)
        return IFS_FS_NO_SPACE;
    switch(inode->mode&0xf000u) {
    case IFS_MINIX_MODE_REGULAR:type=IFS_FS_ENTRY_FILE;break;
    case IFS_MINIX_MODE_DIRECTORY:type=IFS_FS_ENTRY_DIRECTORY;break;
    case IFS_MINIX_MODE_SYMLINK:type=IFS_FS_ENTRY_LINK;break;
    case 0020000u:type=IFS_FS_ENTRY_CHAR_DEVICE;break;
    case 0060000u:type=IFS_FS_ENTRY_BLOCK_DEVICE;break;
    case 0010000u:type=IFS_FS_ENTRY_FIFO;break;
    case 0140000u:type=IFS_FS_ENTRY_SOCKET;break;
    default:return IFS_FS_UNSUPPORTED;
    }
    memcpy(out->name,name,bytes);
    out->name[bytes]='\0';
    out->name_bytes=bytes;
    out->type=type;
    out->attributes=inode->mode;
    out->size_bytes=inode->size_bytes;
    return IFS_FS_OK;
}
static int stat_path(void *volume,const char *path,IfsFsEntryV2 *out)
{
    IfsMinixInode inode;
    const char *name=NULL;
    uint32_t bytes=0;
    int rc;
    if(!live(volume))return IFS_FS_INVALID;
    last_read_error=IFS_FS_OK;
    rc=resolve(path,&inode,&name,&bytes);
    return rc?rc:fill(out,&inode,name,bytes);
}
static int guarded_stat_path(void *volume,const char *path,IfsFsEntryV2 *out)
{
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(stat_path(volume,path,out));
}

static int directory_entry(void *volume,const char *path,uint32_t index,
                           IfsFsEntryV2 *out)
{
    IfsMinixInode directory,file;
    uint32_t returned=0u;
    int rc;
    if(!live(volume))return IFS_FS_INVALID;
    last_read_error=IFS_FS_OK;
    rc=resolve_follow(path,&directory);
    if(rc)return rc;
    if((directory.mode&0xf000u)!=IFS_MINIX_MODE_DIRECTORY)
        return IFS_FS_INVALID;
    for(uint32_t i=0u;;++i) {
        IfsMinixDirent dent={0};
        const char *zero;
        uint32_t len;
        rc=native()->entry(&session.media,&directory,i,&dent);
        if(rc)return rc==1?IFS_FS_END:
            last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;
        zero=memchr(dent.name,'\0',sizeof(dent.name));
        if(!zero)return IFS_FS_CORRUPT;
        len=(uint32_t)(zero-dent.name);
        if((len==1u && dent.name[0]=='.') ||
           (len==2u && dent.name[0]=='.' && dent.name[1]=='.'))
            continue;
        if(returned++!=index)continue;
        if(native()->inode(&session.media,dent.inode_number,&file)!=0)
            return last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;
        return fill(out,&file,dent.name,len);
    }
}
static int guarded_directory_entry(void *volume,const char *path,uint32_t index,
                           IfsFsEntryV2 *out)
{
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(directory_entry(volume,path,index,out));
}

static int read_file(void *volume,const char *path,uint64_t at,
                     void *data,uint32_t length)
{
    IfsMinixInode inode;
    int rc;
    if(!live(volume) || (!data && length))return IFS_FS_INVALID;
    last_read_error=IFS_FS_OK;
    rc=resolve_follow(path,&inode);
    if(rc)return rc;
    if((inode.mode&0xf000u)!=IFS_MINIX_MODE_REGULAR)
        return IFS_FS_INVALID;
    if(at>inode.size_bytes || length>inode.size_bytes-at)
        return IFS_FS_UNSUPPORTED;
    return native()->read(&session.media,&inode,at,data,length)==0?
        IFS_FS_OK:
        last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;
}
static int guarded_read_file(void *volume,const char *path,uint64_t at,
                     void *data,uint32_t length)
{
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(read_file(volume,path,at,data,length));
}

#if !defined(IFS_MINIX_FIRMWARE_BUILD)
/* V3 non-journalled allocation transaction. Stage complete filesystem
 * blocks, including their original contents, before touching the medium.
 * Ordinary I/O failures roll back all attempted writes; a failed rollback
 * poisons the mounted writer. This is not a power-loss journal. Allocation
 * deliberately continues at the next free zone, so interleaved appends
 * create genuine noncontiguous extents without manufacturing fake maps. */
typedef struct MutPatch {
    uint32_t block;
    uint8_t *before,*after;
    int dirty;
    struct MutPatch *prev,*next;
} MutPatch;
typedef struct {
    MutPatch *head,*tail;
    uint32_t hint;
    uint64_t allocated,freed;
} Mutation;
static uint32_t mut_get32(const uint8_t *p)
{
    return (uint32_t)p[0]|((uint32_t)p[1]<<8)|
           ((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static void mut_put16(uint8_t *p,uint32_t x)
{p[0]=(uint8_t)x;p[1]=(uint8_t)(x>>8);}
static void mut_put32(uint8_t *p,uint32_t x)
{mut_put16(p,x);mut_put16(p+2,x>>16);}
static uint32_t mut_blocksize(void){return session.media.block_bytes;}
static int mut_allowed(void *volume)
{
    if(!live(volume))return IFS_FS_INVALID;
    if((session.host.capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(session.host.capabilities&IFS_FS_HOST_EXCLUSIVE) ||
       !(session.host.capabilities&IFS_FS_HOST_DURABLE))return IFS_FS_ACCESS;
    if(session.write_fault || session.reloc_state==2)return IFS_FS_IO_ERROR;
    if(session.reloc_plan)return IFS_FS_BUSY;
    return IFS_FS_OK;
}
static void mut_release(Mutation *t)
{
    while(t->head){MutPatch *p=t->head;t->head=p->next;
        session.host.release(session.host.context,p);}
}
static int mut_patch(Mutation *t,uint32_t block,MutPatch **out)
{
    if((uint64_t)block>=((uint64_t)session.media.zone_count<<session.media.zone_shift))return IFS_FS_CORRUPT;
    for(MutPatch *p=t->head;p;p=p->next)
        if(p->block==block){*out=p;return IFS_FS_OK;}
    const uint32_t bs=mut_blocksize();
    MutPatch *p=session.host.allocate(session.host.context,sizeof(*p)+2u*bs);
    if(!p)return IFS_FS_NO_MEMORY;
    uint8_t *mem=(uint8_t*)(p+1);
    int rc=ifs_fs_host_read_bytes_v2(&session.host,(uint64_t)block*bs,mem,bs);
    if(rc!=IFS_FS_OK){session.host.release(session.host.context,p);return rc;}
    memcpy(mem+bs,mem,bs);
    *p=(MutPatch){.block=block,.before=mem,.after=mem+bs,.prev=t->tail};
    if(t->tail)t->tail->next=p;else t->head=p;
    t->tail=p;*out=p;return IFS_FS_OK;
}
static int mut_commit(Mutation *t)
{
    const IfsFsHostRuntimeV2 *h=&session.host;
    const uint32_t bs=mut_blocksize();
    MutPatch *attempted=NULL;
    int rc=IFS_FS_OK;
    if(t->allocated>session.verified_free_zones+t->freed)return IFS_FS_CORRUPT;
    for(MutPatch *p=t->head;p;p=p->next) {
        if(!p->dirty)continue;
        if(h->cancelled && h->cancelled(h->context)){rc=IFS_FS_BUSY;break;}
        attempted=p;
        rc=ifs_fs_host_write_bytes_v2(h,(uint64_t)p->block*bs,p->after,bs);
        if(rc!=IFS_FS_OK)break;
    }
    if(rc==IFS_FS_OK && h->flush(h->context)!=0)rc=IFS_FS_IO_ERROR;
    if(rc!=IFS_FS_OK) {
        int failed=0;
        while(attempted) {
            MutPatch *p=attempted;attempted=p->prev;
            if(p->dirty && ifs_fs_host_write_bytes_v2(h,(uint64_t)p->block*bs,
                                      p->before,bs)!=IFS_FS_OK)failed=1;
        }
        if(h->flush(h->context)!=0)failed=1;
        if(failed)session.write_fault=1;
        return rc;
    }
    session.verified_free_zones=session.verified_free_zones+t->freed-t->allocated;
    session.allocation_hint=t->hint;
    return IFS_FS_OK;
}
/* The two allocation maps have distinct origins. For zmap, bit one
 * represents the first data zone; inode bit zero is also reserved. */
static int mut_bit(Mutation *t,int zone,uint32_t bit,int set,int *allocated)
{
    const IfsMinixVolume *v=&session.media;
    const uint32_t bits=v->block_bytes*8u;
    const uint32_t count=zone?v->bitmap_zone_blocks:v->bitmap_inode_blocks;
    const uint32_t base=2u+(zone?v->bitmap_inode_blocks:0u);
    if(bit/bits>=count)return IFS_FS_CORRUPT;
    MutPatch *p;
    int rc=mut_patch(t,base+bit/bits,&p);
    if(rc!=IFS_FS_OK)return rc;
    uint32_t local=bit%bits;
    uint8_t mask=(uint8_t)(1u<<(local%8u));
    *allocated=(p->after[local/8u]&mask)!=0u;
    if(set>0 && !*allocated){p->after[local/8u]|=mask;p->dirty=1;}
    if(set<0 && *allocated){p->after[local/8u]&=(uint8_t)~mask;p->dirty=1;}
    return IFS_FS_OK;
}
static int mut_alloc(Mutation *t,int zone,uint32_t *out)
{
    const IfsMinixVolume *v=&session.media;
    const uint32_t lo=zone?v->first_data_zone:1u;
    const uint32_t hi=zone?v->zone_count-1u:v->inode_count;
    uint32_t start=zone?t->hint:2u;
    if(start<lo || start>hi)start=lo;
    uint32_t n=start;
    do {
        if(session.host.cancelled && session.host.cancelled(session.host.context))
            return IFS_FS_BUSY;
        int used=0;
        int rc=mut_bit(t,zone,zone?n-lo+1u:n,1,&used);
        if(rc!=IFS_FS_OK)return rc;
        if(!used) {
            *out=n;
            if(zone) {
                if(t->allocated>=session.verified_free_zones+t->freed)return IFS_FS_CORRUPT;
                ++t->allocated;
                t->hint=n==hi?lo:n+1u;
                for(uint32_t b=0;b<(1u<<v->zone_shift);++b){
                    MutPatch *p;
                    rc=mut_patch(t,(n<<v->zone_shift)+b,&p);
                    if(rc!=IFS_FS_OK)return rc;
                    memset(p->after,0,v->block_bytes);p->dirty=1;
                }
            }
            return IFS_FS_OK;
        }
        n=n==hi?lo:n+1u;
    }while(n!=start);
    return IFS_FS_NO_SPACE;
}
static int mut_inode(Mutation *t,uint32_t number,MutPatch **p,uint8_t **raw)
{
    const IfsMinixVolume *v=&session.media;
    if(!number || number>v->inode_count)return IFS_FS_CORRUPT;
    uint64_t at=(uint64_t)(number-1u)*v->inode_bytes;
    int rc=mut_patch(t,v->inode_table_block+(uint32_t)(at/v->block_bytes),p);
    if(rc==IFS_FS_OK)*raw=(*p)->after+at%v->block_bytes;
    return rc;
}
/* All legacy versions use the same allocation bit numbering, but V1
 * has 16-bit pointers and a distinct 32-byte inode layout. Never
 * interpret its ownership or timestamp bytes as V2/V3 zone pointers. */
static uint32_t mut_get16(const uint8_t *p){return (uint32_t)p[0]|((uint32_t)p[1]<<8);}
static uint32_t mut_width(void){return session.media.pointer_bytes;}
static uint32_t mut_ptr(const uint8_t *p){return mut_width()==2u?mut_get16(p):mut_get32(p);}
static void mut_setptr(uint8_t *p,uint32_t n){if(mut_width()==2u)mut_put16(p,n);else mut_put32(p,n);}
static uint8_t *mut_rootptr(uint8_t *raw,unsigned i)
{return raw+(session.media.version==1u?14u:24u)+mut_width()*i;}
static unsigned mut_links(const uint8_t *raw){return session.media.version==1u?raw[13]:mut_get16(raw+2);}
static void mut_setlinks(uint8_t *raw,unsigned n){if(session.media.version==1u)raw[13]=(uint8_t)n;else mut_put16(raw+2,n);}
static unsigned mut_linkmax(void){return 32767u;}
/* Original MINIX maps seven direct zones and two levels of indirection.
 * Slot nine is retained for reading Linux-extension media, not new allocation. */
static uint64_t native_file_limit(uint32_t bs,uint32_t width,uint32_t zs)
{
    const uint64_t n=bs/width,limit=(7u+n+n*n)*zs;
    return limit>UINT32_MAX?UINT32_MAX:limit;
}
static uint32_t mut_size(const uint8_t *raw){return mut_get32(raw+(session.media.version==1u?4u:8u));}
static void mut_setsize(uint8_t *raw,uint32_t n){mut_put32(raw+(session.media.version==1u?4u:8u),n);}
static int mut_zone(Mutation *t,uint8_t *inode,uint64_t logical,
                    int allocate,uint32_t *out)
{
    const uint64_t n=mut_blocksize()/mut_width();
    if(allocate && logical>=7u+n+n*n)return IFS_FS_NO_SPACE;
    unsigned levels=0;uint64_t indexes[3]={0};unsigned slot;
    if(logical<7u)slot=(unsigned)logical;
    else if((logical-=7u)<n){slot=7u;levels=1u;indexes[0]=logical;}
    else if((logical-=n)<n*n){slot=8u;levels=2u;indexes[0]=logical/n;indexes[1]=logical%n;}
    else if(session.media.version!=1u && (logical-=n*n)<n*n*n) {
        slot=9u;levels=3u;indexes[0]=logical/(n*n);
        indexes[1]=(logical/n)%n;indexes[2]=logical%n;
    } else return IFS_FS_NO_SPACE;
    uint8_t *ptr=mut_rootptr(inode,slot);
    MutPatch *owner=NULL;
    for(unsigned level=0;;++level) {
        uint32_t value=mut_ptr(ptr);
        if(!value) {
            if(!allocate){*out=0;return IFS_FS_OK;}
            int rc=mut_alloc(t,1,&value);
            if(rc!=IFS_FS_OK)return rc;
            mut_setptr(ptr,value);
            if(owner)owner->dirty=1;
        } else {
            if(value<session.media.first_data_zone || value>=session.media.zone_count)
                return IFS_FS_CORRUPT;
            int used=0;
            int rc=mut_bit(t,1,value-session.media.first_data_zone+1u,0,&used);
            if(rc!=IFS_FS_OK)return rc;
            if(!used)return IFS_FS_CORRUPT;
        }
        if(level==levels){*out=value;return IFS_FS_OK;}
        int rc=mut_patch(t,value<<session.media.zone_shift,&owner);
        if(rc!=IFS_FS_OK)return rc;
        ptr=owner->after+mut_width()*indexes[level];
    }
}
static void mut_time(uint8_t *raw)
{
    if(!session.host.realtime_ns)return;
    uint64_t now=session.host.realtime_ns(session.host.context)/UINT64_C(1000000000);
    if(now>UINT32_MAX)now=UINT32_MAX;
    if(session.media.version==1u)mut_put32(raw+8,(uint32_t)now);
    else{mut_put32(raw+16,(uint32_t)now);mut_put32(raw+20,(uint32_t)now);}
}
static Mutation *mut_begin(void)
{
    Mutation *t=session.host.allocate(session.host.context,sizeof(*t));
    if(t){memset(t,0,sizeof(*t));t->hint=session.allocation_hint;}
    return t;
}
static int mut_finish(Mutation *t,int rc)
{
    if(rc==IFS_FS_OK)rc=mut_commit(t);
    mut_release(t);session.host.release(session.host.context,t);return rc;
}
static int mut_free_zone(Mutation *t,uint32_t z)
{
    if(z<session.media.first_data_zone||z>=session.media.zone_count)return IFS_FS_CORRUPT;
    int used=0,rc=mut_bit(t,1,z-session.media.first_data_zone+1u,-1,&used);
    if(rc)return rc;
    if(!used)return IFS_FS_CORRUPT;
    ++t->freed;return IFS_FS_OK;
}
/* Prune direct and indirect trees by logical range, without allocating
 * holes or iterating over the logical size of a sparse file. Clearing the
 * bitmap twice is rejected; staged metadata is discarded on any failure. */
static int mut_prune(Mutation *t,uint8_t *ptr,unsigned level,uint64_t keep)
{
    uint32_t z=mut_ptr(ptr);
    if(!z)return IFS_FS_OK;
    const uint32_t n=mut_blocksize()/mut_width();
    if(!level){
        if(keep)return IFS_FS_OK;
        int rc=mut_free_zone(t,z);if(!rc)mut_setptr(ptr,0);return rc;
    }
    uint64_t span=1u;for(unsigned i=1;i<level;++i)span*=n;
    if(keep>=span*n)return IFS_FS_OK;
    if(z<session.media.first_data_zone||z>=session.media.zone_count)return IFS_FS_CORRUPT;
    int used=0,rc=mut_bit(t,1,z-session.media.first_data_zone+1u,0,&used);
    if(rc||!used)return rc?rc:IFS_FS_CORRUPT;
    MutPatch *p;rc=mut_patch(t,z<<session.media.zone_shift,&p);if(rc)return rc;
    int nonempty=0;
    for(uint32_t i=0;i<n;++i){
        uint8_t *q=p->after+i*mut_width();uint32_t before=mut_ptr(q);
        uint64_t start=(uint64_t)i*span,remaining=keep>start?keep-start:0;
        if(remaining>span)remaining=span;
        rc=mut_prune(t,q,level-1,remaining);if(rc)return rc;
        if(mut_ptr(q)!=before)p->dirty=1;
        if(mut_ptr(q))nonempty=1;
    }
    if(!nonempty){rc=mut_free_zone(t,z);if(!rc)mut_setptr(ptr,0);}
    return rc;
}
static int mut_zero_tail(Mutation *t,uint8_t *raw,uint64_t size)
{
    uint32_t bs=mut_blocksize(),zs=session.media.zone_bytes,within=(uint32_t)(size%zs),zone;
    if(!within)return IFS_FS_OK;
    int rc=mut_zone(t,raw,size/zs,0,&zone);if(rc||!zone)return rc;
    while(within<zs){
        MutPatch *p;rc=mut_patch(t,(zone<<session.media.zone_shift)+within/bs,&p);if(rc)return rc;
        uint32_t off=within%bs;
        memset(p->after+off,0,bs-off);p->dirty=1;within+=bs-off;
    }
    return IFS_FS_OK;
}
static int mut_resize(Mutation *t,uint8_t *raw,uint64_t size)
{
    uint64_t old=mut_size(raw),bs=mut_blocksize(),zs=session.media.zone_bytes;
    if(size>session.media.max_file_bytes||size>UINT32_MAX||
       (size>old&&size>native_file_limit((uint32_t)bs,mut_width(),(uint32_t)zs)))return IFS_FS_NO_SPACE;
    int rc=IFS_FS_OK;
    if(size<old){
        uint64_t keep=(size+zs-1u)/zs,span=1;
        unsigned slots=session.media.version==1u?9u:10u;
        for(unsigned i=0;i<slots;++i){
            unsigned level=i<7u?0u:i-6u;
            if(level)span*=bs/mut_width();
            uint64_t remain=keep<span?keep:span;
            rc=mut_prune(t,mut_rootptr(raw,i),level,remain);if(rc)return rc;
            keep-=remain;
        }
        rc=mut_zero_tail(t,raw,size);
    }else if(size>old)rc=mut_zero_tail(t,raw,old);
    if(!rc)mut_setsize(raw,(uint32_t)size);
    return rc;
}
static int mut_write(Mutation *t,uint8_t *raw,uint64_t at,const void *data,uint32_t bytes)
{
    const uint8_t *source=data;
    uint32_t bs=mut_blocksize();
    uint64_t limit=native_file_limit(bs,mut_width(),session.media.zone_bytes);
    if(limit>session.media.max_file_bytes)limit=session.media.max_file_bytes;
    if(at>limit||bytes>limit-at)return IFS_FS_NO_SPACE;
    uint64_t end=at+bytes;
    if(end>mut_size(raw)){int rc=mut_resize(t,raw,end);if(rc)return rc;}
    while(bytes){
        uint32_t z,within=(uint32_t)(at%bs),take=bs-within;
        if(take>bytes)take=bytes;
        int rc=mut_zone(t,raw,at/session.media.zone_bytes,1,&z);if(rc)return rc;
        MutPatch *p;rc=mut_patch(t,(z<<session.media.zone_shift)+(uint32_t)((at%session.media.zone_bytes)/bs),&p);if(rc)return rc;
        memcpy(p->after+within,source,take);p->dirty=1;
        at+=take;source+=take;bytes-=take;
    }
    return IFS_FS_OK;
}
static unsigned mut_dirprefix(void){return session.media.version==3u?4u:2u;}
static uint32_t mut_dirid(const uint8_t *raw){return mut_dirprefix()==4u?mut_get32(raw):mut_get16(raw);}
static int mut_parent(const char *path,IfsMinixInode *dir,const char **name)
{
    if(!path||path[0]!='/'||!path[1]||strnlen(path,4096u)>=4096u)return IFS_FS_INVALID;
    *name=strrchr(path,'/')+1;size_t count=strlen(*name);
    if(!count||count>session.media.name_bytes||!strcmp(*name,".")||!strcmp(*name,".."))return IFS_FS_INVALID;
    char parent[4096];size_t prefix=(size_t)(*name-path)-1u;
    if(!prefix){parent[0]='/';parent[1]=0;}
    else{memcpy(parent,path,prefix);parent[prefix]=0;}
    last_read_error=IFS_FS_OK;
    int rc=resolve_follow(parent,dir);if(rc)return rc;
    return (dir->mode&0xf000u)==IFS_MINIX_MODE_DIRECTORY?IFS_FS_OK:IFS_FS_NOT_FOUND;
}
/* Use exact native directory records, preserving the short-name variants.
 * The first vacant slot is retained for insertion but an existing name
 * always takes precedence, even if a free slot precedes it. */
static int mut_slot(const IfsMinixInode *dir,const char *name,uint64_t *at,uint32_t *id)
{
    unsigned width=session.media.directory_bytes,prefix=mut_dirprefix();
    if(dir->size_bytes%width)return IFS_FS_CORRUPT;
    *id=0;*at=dir->size_bytes;
    size_t count=strlen(name);
    uint8_t rec[64];
    for(uint64_t off=0;off<dir->size_bytes;off+=width){
        if(native()->read(&session.media,dir,off,rec,width))
            return last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;
        uint32_t n=mut_dirid(rec);
        if(n>session.media.inode_count)return IFS_FS_CORRUPT;
        if(!n){if(!*id&&*at==dir->size_bytes)*at=off;continue;}
        if(!memcmp(rec+prefix,name,count)&&(count==session.media.name_bytes||!rec[prefix+count])){
            if(*id)return IFS_FS_CORRUPT;
            *at=off;*id=n;
        }
    }
    return IFS_FS_OK;
}
static int mut_dent(Mutation *t,uint8_t *dir,uint64_t at,uint32_t id,const char *name)
{
    uint8_t rec[64]={0};unsigned prefix=mut_dirprefix();
    if(id){if(!name)return IFS_FS_INVALID;
        size_t len=strlen(name);if(!len||len>session.media.name_bytes)return IFS_FS_INVALID;
        if(prefix==4)mut_put32(rec,id);else mut_put16(rec,id);
        memcpy(rec+prefix,name,len);}
    return mut_write(t,dir,at,rec,session.media.directory_bytes);
}
static int mut_fetch(uint32_t id,IfsMinixInode *node)
{return native()->inode(&session.media,id,node)?(last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT):IFS_FS_OK;}
static int mut_empty(const IfsMinixInode *dir)
{
    uint64_t at;uint32_t id;
    int rc=mut_slot(dir,".",&at,&id);if(rc)return rc;
    if(id!=dir->inode_number||at!=0)return IFS_FS_CORRUPT;
    rc=mut_slot(dir,"..",&at,&id);if(rc)return rc;
    if(!id||at!=session.media.directory_bytes)return IFS_FS_CORRUPT;
    for(uint32_t i=0;;++i){
        IfsMinixDirent e;int result=native()->entry(&session.media,dir,i,&e);
        if(result==1)return IFS_FS_OK;
        if(result)return last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;
        if(strcmp(e.name,".")&&strcmp(e.name,".."))return IFS_FS_ACCESS;
    }
}
static int mut_reclaim(Mutation *t,IfsMinixInode *node,uint8_t *raw)
{
    unsigned type=node->mode&0xf000u;
    if(type==IFS_MINIX_MODE_DIRECTORY||type==IFS_MINIX_MODE_REGULAR||type==IFS_MINIX_MODE_SYMLINK){
        int rc=mut_resize(t,raw,0);if(rc)return rc;
    }
    int used=0,rc=mut_bit(t,0,node->inode_number,-1,&used);
    if(rc||!used)return rc?rc:IFS_FS_CORRUPT;
    memset(raw,0,session.media.inode_bytes);return IFS_FS_OK;
}
static int mut_drop(Mutation *t,IfsMinixInode *node,uint8_t *parent)
{
    MutPatch *p;uint8_t *raw;int rc=mut_inode(t,node->inode_number,&p,&raw);if(rc)return rc;
    unsigned links=mut_links(raw);int directory=(node->mode&0xf000u)==IFS_MINIX_MODE_DIRECTORY;
    if(!links||(directory&&links!=2u))return IFS_FS_CORRUPT;
    if(directory||links==1u){
        /* Keep the native inode and its allocations alive until its
         * last open handle closes; rename never changes handle identity. */
        if(inode_open(node->inode_number)){mut_setlinks(raw,0);mut_time(raw);}
        else{rc=mut_reclaim(t,node,raw);if(rc)return rc;}
        if(directory){unsigned n=mut_links(parent);if(n<=2)return IFS_FS_CORRUPT;mut_setlinks(parent,n-1);}
    }else{mut_setlinks(raw,links-1u);mut_time(raw);}
    p->dirty=1;return IFS_FS_OK;
}
static int create_node(void *volume,const char *path,uint32_t type,const char *target)
{
    int rc=mut_allowed(volume);if(rc)return rc;
    if(type<IFS_FS_ENTRY_FILE||type>IFS_FS_ENTRY_SOCKET)return IFS_FS_UNSUPPORTED;
    size_t targetlen=0;
    if(type==IFS_FS_ENTRY_LINK){if(!target)return IFS_FS_INVALID;targetlen=strnlen(target,mut_blocksize());
        if(!targetlen||targetlen>=mut_blocksize())return IFS_FS_INVALID;}
    IfsMinixInode dir;const char *name;uint64_t at;uint32_t id,ino;
    rc=mut_parent(path,&dir,&name);if(rc)return rc;
    rc=mut_slot(&dir,name,&at,&id);if(rc)return rc;if(id)return IFS_FS_EXISTS;
    Mutation *t=mut_begin();if(!t)return IFS_FS_NO_MEMORY;
    MutPatch *dp,*fp;uint8_t *d,*f;
    rc=mut_alloc(t,0,&ino);if(rc)goto done;
    rc=mut_inode(t,ino,&fp,&f);if(rc)goto done;
    rc=mut_inode(t,dir.inode_number,&dp,&d);if(rc)goto done;
    memset(f,0,session.media.inode_bytes);
    static const uint16_t modes[]={0,0100644u,0040755u,0120777u,0020600u,0060600u,0010600u,0140600u};
    mut_put16(f,modes[type]);
    mut_setlinks(f,type==IFS_FS_ENTRY_DIRECTORY?2:1);
    if(session.media.version==1u){mut_put16(f+2,dir.uid);f[12]=(uint8_t)dir.gid;}
    else{mut_put16(f+4,dir.uid);mut_put16(f+6,dir.gid);}
    mut_time(f);if(session.media.version!=1u)memcpy(f+12,f+16,4);fp->dirty=1;
    if(type==IFS_FS_ENTRY_DIRECTORY){
        unsigned n=mut_links(d);if(n>=mut_linkmax()){rc=IFS_FS_NO_SPACE;goto done;}
        mut_setlinks(d,n+1);
        rc=mut_dent(t,f,0,ino,".");if(!rc)rc=mut_dent(t,f,session.media.directory_bytes,dir.inode_number,"..");
    }else if(type==IFS_FS_ENTRY_LINK)rc=mut_write(t,f,0,target,(uint32_t)targetlen);
    if(!rc)rc=mut_dent(t,d,at,ino,name);
    if(!rc){mut_time(d);dp->dirty=1;}
done:return mut_finish(t,rc);
}
static int guarded_create_file(void *volume,const char *path,uint32_t type)
{
    if(!v2_enter_operation())return IFS_FS_BUSY;
    return v2_leave_operation(type==IFS_FS_ENTRY_LINK?IFS_FS_UNSUPPORTED:create_node(volume,path,type,NULL));
}
static int write_file(void *volume,const char *path,uint64_t at,const void *data,uint32_t length)
{
    int rc=mut_allowed(volume);if(rc)return rc;
    if(!data&&length)return IFS_FS_INVALID;
    IfsMinixInode inode;last_read_error=IFS_FS_OK;
    rc=resolve_follow(path,&inode);if(rc)return rc;
    if((inode.mode&0xf000u)!=IFS_MINIX_MODE_REGULAR)return IFS_FS_INVALID;
    if(!length)return IFS_FS_OK;
    Mutation *t=mut_begin();if(!t)return IFS_FS_NO_MEMORY;
    MutPatch *p;uint8_t *raw;
    rc=mut_inode(t,inode.inode_number,&p,&raw);
    if(!rc)rc=mut_write(t,raw,at,data,length);
    if(!rc){mut_time(raw);p->dirty=1;}
    return mut_finish(t,rc);
}
static int truncate_file(void *volume,const char *path,uint64_t length)
{
    int rc=mut_allowed(volume);if(rc)return rc;
    IfsMinixInode inode;last_read_error=IFS_FS_OK;
    rc=resolve_follow(path,&inode);if(rc)return rc;
    if((inode.mode&0xf000u)!=IFS_MINIX_MODE_REGULAR)return IFS_FS_INVALID;
    Mutation *t=mut_begin();if(!t)return IFS_FS_NO_MEMORY;
    MutPatch *p;uint8_t *raw;
    rc=mut_inode(t,inode.inode_number,&p,&raw);
    if(!rc)rc=mut_resize(t,raw,length);
    if(!rc){mut_time(raw);p->dirty=1;}
    return mut_finish(t,rc);
}
static int remove_node(void *volume,const char *path)
{
    int rc=mut_allowed(volume);if(rc)return rc;
    IfsMinixInode dir,node;const char *name;uint64_t at;uint32_t id;
    rc=mut_parent(path,&dir,&name);if(rc)return rc;
    rc=mut_slot(&dir,name,&at,&id);if(rc)return rc;if(!id)return IFS_FS_NOT_FOUND;
    rc=mut_fetch(id,&node);if(rc)return rc;
    if((node.mode&0xf000u)==IFS_MINIX_MODE_DIRECTORY){rc=mut_empty(&node);if(rc)return rc;}
    Mutation *t=mut_begin();if(!t)return IFS_FS_NO_MEMORY;
    MutPatch *p;uint8_t *d;
    rc=mut_inode(t,dir.inode_number,&p,&d);
    if(!rc)rc=mut_drop(t,&node,d);
    if(!rc)rc=mut_dent(t,d,at,0,NULL);
    if(!rc){mut_time(d);p->dirty=1;}
    return mut_finish(t,rc);
}
static int rename_node(void *volume,const char *from,const char *to)
{
    int rc=mut_allowed(volume);if(rc)return rc;
    IfsMinixInode src,dst,node,victim;const char *old,*name;
    uint64_t a,b;uint32_t id,other;
    rc=mut_parent(from,&src,&old);if(rc)return rc;
    rc=mut_parent(to,&dst,&name);if(rc)return rc;
    rc=mut_slot(&src,old,&a,&id);if(rc)return rc;if(!id)return IFS_FS_NOT_FOUND;
    rc=mut_slot(&dst,name,&b,&other);if(rc)return rc;
    if(id==other)return IFS_FS_OK;
    rc=mut_fetch(id,&node);if(rc)return rc;
    int directory=(node.mode&0xf000u)==IFS_MINIX_MODE_DIRECTORY,cross=src.inode_number!=dst.inode_number;
    if(other){
        rc=mut_fetch(other,&victim);if(rc)return rc;
        if(directory!=((victim.mode&0xf000u)==IFS_MINIX_MODE_DIRECTORY))return IFS_FS_INVALID;
        if(directory){rc=mut_empty(&victim);if(rc)return rc;}
    }
    if(directory&&cross){
        IfsMinixInode p=dst;
        for(uint32_t n=0;;++n){
            if(p.inode_number==id)return IFS_FS_INVALID;
            if(p.inode_number==1u)break;
            if(n>=session.media.inode_count||(p.mode&0xf000u)!=IFS_MINIX_MODE_DIRECTORY)return IFS_FS_CORRUPT;
            uint64_t at;uint32_t parent;
            rc=mut_slot(&p,"..",&at,&parent);if(rc)return rc;
            if(!parent||at!=session.media.directory_bytes)return IFS_FS_CORRUPT;
            rc=mut_fetch(parent,&p);if(rc)return rc;
        }
    }
    Mutation *t=mut_begin();if(!t)return IFS_FS_NO_MEMORY;
    MutPatch *sp,*dp,*np;uint8_t *s,*d,*raw;
    rc=mut_inode(t,src.inode_number,&sp,&s);if(!rc)rc=mut_inode(t,dst.inode_number,&dp,&d);
    if(!rc)rc=mut_inode(t,id,&np,&raw);
    if(!rc&&other)rc=mut_drop(t,&victim,d);
    if(!rc&&directory&&cross){
        unsigned sl=mut_links(s),dl=mut_links(d);
        if(sl<=2||dl<2)rc=IFS_FS_CORRUPT;
        else if(dl>=mut_linkmax())rc=IFS_FS_NO_SPACE;
        else{mut_setlinks(s,sl-1);mut_setlinks(d,dl+1);
            rc=mut_dent(t,raw,session.media.directory_bytes,dst.inode_number,"..");}
    }
    if(!rc){
        if(!other&&!cross)rc=mut_dent(t,s,a,id,name);
        else{rc=mut_dent(t,d,b,id,name);if(!rc)rc=mut_dent(t,s,a,0,NULL);}
    }
    if(!rc){mut_time(s);mut_time(d);mut_time(raw);sp->dirty=dp->dirty=np->dirty=1;}
    return mut_finish(t,rc);
}
static int guarded_remove(void *v,const char *p)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(remove_node(v,p));}
static int guarded_rename(void *v,const char *a,const char *b)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(rename_node(v,a,b));}
static int guarded_truncate(void *v,const char *p,uint64_t n)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(truncate_file(v,p,n));}
static int guarded_symlink(void *v,const char *p,const char *target)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(create_node(v,p,IFS_FS_ENTRY_LINK,target));}
static int hardlink_node(void *volume,const char *existing,const char *path)
{
    int rc=mut_allowed(volume);if(rc)return rc;
    IfsMinixInode node,dir;const char *name;uint64_t at;uint32_t id;
    last_read_error=IFS_FS_OK;rc=resolve(existing,&node,NULL,NULL);if(rc)return rc;
    if((node.mode&0xf000u)==IFS_MINIX_MODE_DIRECTORY)return IFS_FS_ACCESS;
    rc=mut_parent(path,&dir,&name);if(rc)return rc;
    rc=mut_slot(&dir,name,&at,&id);if(rc)return rc;if(id)return IFS_FS_EXISTS;
    Mutation *t=mut_begin();if(!t)return IFS_FS_NO_MEMORY;
    MutPatch *p,*dp;uint8_t *raw,*d;
    rc=mut_inode(t,node.inode_number,&p,&raw);if(!rc)rc=mut_inode(t,dir.inode_number,&dp,&d);
    if(!rc){unsigned n=mut_links(raw);
        if(!n)rc=IFS_FS_CORRUPT;
        else if(n>=mut_linkmax())rc=IFS_FS_NO_SPACE;
        else{mut_setlinks(raw,n+1);rc=mut_dent(t,d,at,node.inode_number,name);}}
    if(!rc){mut_time(raw);mut_time(d);p->dirty=dp->dirty=1;}
    return mut_finish(t,rc);
}
static int guarded_hardlink(void *v,const char *a,const char *b)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(hardlink_node(v,a,b));}
static int guarded_write_file(void *volume,const char *path,uint64_t at,
                      const void *data,uint32_t length)
{
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(write_file(volume,path,at,data,length));
}

#endif /* !IFS_MINIX_FIRMWARE_BUILD */

/* Strict Common V2 per-file mapping. An unsupported sparse file is NOT
 * reported as a fake physical extent. Every returned zone comes from the
 * original Minix parser and its allocation bitmap validation. */
static int map_file(void *volume,const char *path,uint64_t first,
                    IfsFsExtentV2 *out,uint32_t capacity,uint32_t *written)
{
    IfsMinixInode inode;
    uint32_t zones[64];
    uint64_t total,count;
    int rc;
    if(!live(volume)||!path||!out||!written||!capacity||capacity>64u)
        return IFS_FS_INVALID;
    *written=0u;
    last_read_error=IFS_FS_OK;
    rc=resolve(path,&inode,NULL,NULL);
    if(rc)return rc;
    if((inode.mode&0xf000u)!=IFS_MINIX_MODE_REGULAR ||
       !session.media.zone_bytes)
        return IFS_FS_UNSUPPORTED;
    total=((uint64_t)inode.size_bytes+session.media.zone_bytes-1u)/
          session.media.zone_bytes;
    if(first>=total)return IFS_FS_END;
    count=total-first;
    if(count>capacity)count=capacity;
    /* Preflight a whole page before exposing any output. No I/O writes. */
    for(uint64_t i=0u;i<count;++i) {
        uint64_t position;
        if(ifs_minix_data_zone(&session.media,&inode,first+i,&zones[i])!=0)
            return IFS_FS_CORRUPT;
        if(!zones[i])continue;
        position=(uint64_t)zones[i]*session.media.zone_bytes;
        if(position>=session.media.volume_bytes ||
           session.media.zone_bytes>session.media.volume_bytes-position)
            return IFS_FS_CORRUPT;
    }
    for(uint64_t i=0u;i<count;++i) {
        const uint64_t logical=(first+i)*session.media.zone_bytes;
        const uint64_t remaining=(uint64_t)inode.size_bytes-logical;
        out[i].logical_offset=logical;
        out[i].physical_offset=(uint64_t)zones[i]*session.media.zone_bytes;
        out[i].length=remaining<session.media.zone_bytes?
                      remaining:session.media.zone_bytes;
        out[i].flags=zones[i]?0u:IFS_FS_EXTENT_HOLE;
        out[i].reserved=0u;
    }
    *written=(uint32_t)count;
    return IFS_FS_OK;
}
static int guarded_map_file(void *volume,const char *path,uint64_t first,
                    IfsFsExtentV2 *out,uint32_t capacity,uint32_t *written)
{
    if (written) *written=0u;
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(map_file(volume,path,first,out,capacity,written));
}

#if !defined(IFS_MINIX_FIRMWARE_BUILD)
#include "minix_handles.h"
#include "minix_check.h"
#include "minix_relocation.h"
/* Walk a verified native bitmap, including bytes outside the data heap. */
static int bitmap_page(uint64_t first,uint64_t limit,uint64_t base,uint64_t end,
                       uint32_t unit,const uint8_t *bitmap,
                       IfsFsAllocationRangeV2 *ranges,uint32_t capacity,uint32_t *written)
{
    uint64_t at=first;
    if(at==limit)return IFS_FS_END;
    while(at<limit && *written<capacity){
        uint64_t next;uint32_t state;
        if(at<base){next=base;state=IFS_FS_SPACE_RESERVED;}
        else if(at>=end){next=limit;state=IFS_FS_SPACE_RESERVED;}
        else {
            uint32_t b=(uint32_t)((at-base)/unit);
            int used=mr_test_bit(bitmap,b+1u);
            state=used?IFS_FS_SPACE_ALLOCATED:IFS_FS_SPACE_FREE;
            ++b;
            while((uint64_t)b*unit<end-base && (mr_test_bit(bitmap,b+1u))==used)++b;
            next=base+(uint64_t)b*unit;
        }
        ranges[(*written)++]=(IfsFsAllocationRangeV2){at,next-at,state,0u};
        at=next;
    }
    return IFS_FS_OK;
}
static int allocation_map(void *volume,uint64_t first,IfsFsAllocationRangeV2 *ranges,
                          uint32_t capacity,uint32_t *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0u;
    if(!v2_enter_operation())return IFS_FS_BUSY;
    const IfsMinixVolume *v=&session.media;const IfsFsHostRuntimeV2 *h=&session.host;
    if(!live(volume)||!ranges||!capacity||first>h->volume_bytes)
        return v2_leave_operation(IFS_FS_INVALID);
    if(session.reloc_state==2 || session.write_fault)return v2_leave_operation(IFS_FS_BUSY);
    uint32_t bs=v->block_bytes,ib=v->inode_count/8u+1u,zb=(v->zone_count-v->first_data_zone)/8u+1u;
    uint8_t *imap=h->allocate(h->context,ib),*zmap=h->allocate(h->context,zb),
            *owned=h->allocate(h->context,zb);
    int rc=IFS_FS_NO_MEMORY;
    if(!imap||!zmap||!owned)goto done;
    memset(owned,0,zb);
    rc=mr_read((uint64_t)2u*bs,imap,ib);
    if(rc==IFS_FS_OK)rc=mr_read((uint64_t)(2u+v->bitmap_inode_blocks)*bs,zmap,zb);
    if(rc!=IFS_FS_OK)goto done;
    if(!(zmap[0]&1u)){rc=IFS_FS_CORRUPT;goto done;}
    for(uint32_t ino=1u;ino<=v->inode_count;++ino){
        if(mr_cancelled()){rc=IFS_FS_BUSY;goto done;}
        if(!mr_test_bit(imap,ino))continue;
        IfsMinixInode f;
        if(native()->inode(v,ino,&f)!=0){rc=IFS_FS_CORRUPT;goto done;}
        uint16_t mode=f.mode&0xf000u;
        if(mode!=IFS_MINIX_MODE_REGULAR && mode!=IFS_MINIX_MODE_DIRECTORY &&
           mode!=IFS_MINIX_MODE_SYMLINK){
            if(f.size_bytes){rc=IFS_FS_UNSUPPORTED;goto done;}
            continue;
        }
        for(unsigned i=0;i<10u;++i){
            rc=mr_claim(f.zone[i],i<7u?0u:i-6u,zmap,owned);
            if(rc!=IFS_FS_OK)goto done;
        }
    }
    uint64_t free_zones=0u;
    for(uint32_t zone=v->first_data_zone;zone<v->zone_count;++zone){
        uint32_t bit=zone-v->first_data_zone+1u;
        if(mr_test_bit(zmap,bit)!=mr_test_bit(owned,bit)){rc=IFS_FS_CORRUPT;goto done;}
        if(!mr_test_bit(zmap,bit))++free_zones;
    }
    if(free_zones!=session.verified_free_zones || (uint64_t)v->zone_count*v->zone_bytes>h->volume_bytes){
        rc=IFS_FS_CORRUPT;goto done;
    }
    rc=bitmap_page(first,h->volume_bytes,(uint64_t)v->first_data_zone*v->zone_bytes,
                   (uint64_t)v->zone_count*v->zone_bytes,v->zone_bytes,zmap,ranges,capacity,written);
done:
    if(imap)h->release(h->context,imap);
    if(zmap)h->release(h->context,zmap);
    if(owned)h->release(h->context,owned);
    if(rc!=IFS_FS_OK)*written=0u;
    return v2_leave_operation(rc);
}
static const IfsFsAllocationOpsV2 allocation_group={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsAllocationOpsV2),
             IFS_FS_GROUP_ALLOCATION,0u,IFS_FS_ALLOCATION_ALL},
    .map=allocation_map
};

#endif
static const IfsFsDefragOpsV2 defrag_map_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsDefragOpsV2),
             IFS_FS_GROUP_DEFRAG,0u,
#if defined(IFS_MINIX_FIRMWARE_BUILD)
             IFS_FS_DEFRAG_MAP},
#else
             IFS_FS_DEFRAG_ALL},
#endif
    .map=guarded_map_file
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
    ,.plan=guarded_mr_plan,.execute=guarded_mr_execute,
    .verify=guarded_mr_verify,.recover=guarded_mr_recover,
    .release_plan=guarded_mr_release
#endif
};
#include "filesystem_identity_v2.h"

static int identify_format_v2(const IfsFsHostRuntimeV2 *h)
{
    uint8_t b[10];
    int rc = ifs_id_read(h, 1040u, b, sizeof b);
    if (rc) return rc;
    const uint16_t legacy = ifs_id_le16(b);
    return ifs_id_le16(b+8) == 0x4d5au && legacy != 0x137fu && legacy != 0x138fu &&
           legacy != 0x2468u && legacy != 0x2478u ? IFS_FS_OK : IFS_FS_NOT_FOUND;
}

static const IfsFsIdentityCoreV2 core={
    {
        .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsIdentityCoreV2),
                 IFS_FS_GROUP_CORE,0u,
                 IFS_FS_CORE_PROBE|IFS_FS_CORE_MOUNT|IFS_FS_CORE_STAT|
#if defined(IFS_MINIX_FIRMWARE_BUILD)
                 IFS_FS_CORE_LIST|IFS_FS_CORE_READ},
#else
                 IFS_FS_CORE_LIST|IFS_FS_CORE_READ|IFS_FS_CORE_WRITE|IFS_FS_CORE_CREATE|IFS_FS_CORE_REMOVE|IFS_FS_CORE_RENAME|IFS_FS_CORE_TRUNCATE},
#endif
        .probe=guarded_probe,.mount=guarded_mount_volume,.unmount=guarded_unmount_volume,
        .stat=guarded_stat_path,.directory_entry=guarded_directory_entry,
        .read=guarded_read_file
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
        ,.write=guarded_write_file,.create=guarded_create_file,.remove=guarded_remove,.rename=guarded_rename,.truncate=guarded_truncate
#endif
    },
    IFS_FS_IDENTITY_TAG_V2, identify_format_v2
};
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
/* Empty Minix V3 volume, using the same on-disk geometry as the native
 * reader. Formatting is exclusively a provider operation. No pathname,
 * external mkfs, kernel driver or retired ABI participates. */
static void format_le16(uint8_t *p,uint32_t x)
{ p[0]=(uint8_t)x; p[1]=(uint8_t)(x>>8); }
static void format_le32(uint8_t *p,uint32_t x)
{ format_le16(p,x); format_le16(p+2,x>>16); }

static int format_v3(const IfsFsHostRuntimeV2 *h,uint32_t variant,
                     const char *label,uint32_t flags)
{
    if(!host_ok(h))return IFS_FS_INVALID;
    if((h->capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(h->capabilities&IFS_FS_HOST_EXCLUSIVE) ||
       !(h->capabilities&IFS_FS_HOST_DURABLE))
        return IFS_FS_ACCESS;
    if(session.active)return IFS_FS_BUSY;
    /* Zero retains the established V3 default. Explicit selectors
     * 1/2 are the native 30-byte-name V1/V2 variants; 4/5 select their
     * original 14-byte directory records. The probe still reports the
     * disk version, not the formatter selector. No native label exists. */
    if((variant!=0u&&variant!=3u)||flags||(variant&&label&&*label))return IFS_FS_UNSUPPORTED;
    const unsigned version=3u;
    const unsigned short_names=0u;
    const uint32_t bs=version==3u&&h->logical_sector_bytes>1024u?
                      h->logical_sector_bytes:1024u;
    const unsigned inode_bytes=version==1u?32u:64u;
    const unsigned dir_bytes=version==3u?64u:short_names?16u:32u;
    const unsigned prefix=version==3u?4u:2u;
    if(bs>4096u || h->volume_bytes%bs ||
       h->volume_bytes/bs<64u || h->volume_bytes/bs>UINT32_MAX)
        return IFS_FS_UNSUPPORTED;
    uint32_t shift=0;const void *opts=NULL;uint32_t optbytes=0;
    int opt_rc=ifs_fs_host_options_v2(h,"minix3",&opts,&optbytes);
    if(opt_rc==IFS_FS_OK){
        uint32_t values[2];if(optbytes!=sizeof values)return IFS_FS_INVALID;
        memcpy(values,opts,sizeof values);if(values[0]!=1u||values[1]>8u)return IFS_FS_INVALID;
        shift=values[1];
    }else if(opt_rc!=IFS_FS_NOT_FOUND)return opt_rc;
    const uint32_t zs=bs<<shift;
    if(h->volume_bytes%zs || h->volume_bytes/zs<8u)return IFS_FS_UNSUPPORTED;
    const uint64_t zones=h->volume_bytes/zs;
    if(version==1u&&zones>UINT16_MAX)return IFS_FS_UNSUPPORTED;
    const uint32_t bits=bs*8u;
    /* Reserve roughly one inode per four zones; cap metadata so the
     * 16-bit first-data-zone field remains representable. */
    uint32_t inodes=(uint32_t)(zones/4u);
    if(inodes>65520u)inodes=65520u;
    if(inodes<16u)inodes=16u;
    const uint32_t imap=(inodes+1u+bits-1u)/bits;
    const uint32_t itable=(inodes*inode_bytes+bs-1u)/bs;
    uint64_t zmap=(zones+bits-1u)/bits;
    const uint64_t base=2u+imap+itable;
    /* Find the smallest bitmap covering the data region, including its
     * reserved bit zero. Its own size reduces the size of that region. */
    while(zmap>1u && ((base+zmap-1u+(1u<<shift)-1u)>>shift)<zones &&
          (zmap-1u)*bits>=zones-((base+zmap-1u+(1u<<shift)-1u)>>shift)+1u)
        --zmap;
    const uint64_t first=(base+zmap+(1u<<shift)-1u)>>shift;
    if(!zmap || zmap>UINT16_MAX || first>UINT16_MAX ||
       first>=zones || zmap*bits<zones-first+1u)
        return IFS_FS_UNSUPPORTED;

    uint8_t block[4096]={0}, super[32]={0};
    int rc;
    /* Invalidate old superblock before any metadata mutation. A failure
     * before the final publication leaves no new valid Minix signature. */
    rc=ifs_fs_host_write_bytes_v2(h,0u,block,bs);
    if(rc!=IFS_FS_OK)return rc;
    rc=ifs_fs_host_write_bytes_v2(h,bs,block,bs);
    if(rc!=IFS_FS_OK)return rc;
    if(h->flush(h->context)!=0)return IFS_FS_IO_ERROR;

    /* Bitmap bit zero and root inode/zone bit one are reserved. Bits
     * outside the declared addressable range must never be allocatable. */
    for(uint32_t kind=0u;kind<2u;++kind) {
        const uint64_t count=kind?zmap:imap;
        const uint64_t valid=kind?zones-first+1u:inodes+1u;
        const uint64_t start=kind?2u+imap:2u;
        for(uint64_t i=0u;i<count;++i) {
            memset(block,0,bs);
            if(!i)block[0]=3u;
            for(uint32_t bit=0u;bit<bits;++bit)
                if(i*bits+bit>=valid)
                    block[bit/8u]|=(uint8_t)(1u<<(bit%8u));
            rc=ifs_fs_host_write_bytes_v2(h,(start+i)*bs,block,bs);
            if(rc!=IFS_FS_OK)return rc;
        }
    }
    /* Root inode is the only allocated inode. Its single data zone
     * contains the two required directory entries, "." and "..". */
    for(uint32_t i=0u;i<itable;++i) {
        memset(block,0,bs);
        if(!i) {
            format_le16(block,0040755u);
            if(version==1u){
                block[13]=2u;format_le32(block+4,2u*dir_bytes);
                format_le16(block+14,(uint32_t)first);
            }else{
                format_le16(block+2,2u);format_le32(block+8,2u*dir_bytes);
                format_le32(block+24,(uint32_t)first);
            }
            if(h->realtime_ns){
                uint64_t now=h->realtime_ns(h->context)/UINT64_C(1000000000);
                if(now>UINT32_MAX)now=UINT32_MAX;
                if(version==1u)format_le32(block+8,(uint32_t)now);
                else for(unsigned at=12;at<=20;at+=4)format_le32(block+at,(uint32_t)now);
            }
        }
        rc=ifs_fs_host_write_bytes_v2(h,(2u+imap+zmap+i)*bs,block,bs);
        if(rc!=IFS_FS_OK)return rc;
    }
    memset(block,0,bs);
    if(version==3u){format_le32(block,1u);format_le32(block+dir_bytes,1u);}
    else{format_le16(block,1u);format_le16(block+dir_bytes,1u);}
    block[prefix]='.';block[dir_bytes+prefix]='.';block[dir_bytes+prefix+1]='.';
    rc=ifs_fs_host_write_bytes_v2(h,first*zs,block,bs);
    if(rc!=IFS_FS_OK)return rc;
    memset(block,0,bs);
    for(uint32_t b=1;b<(1u<<shift);++b){
        rc=ifs_fs_host_write_bytes_v2(h,first*zs+(uint64_t)b*bs,block,bs);
        if(rc!=IFS_FS_OK)return rc;
    }
    if(h->flush(h->context)!=0)return IFS_FS_IO_ERROR;
    /* The original boot area stays empty on new data volumes. Native
     * ordered relocation and ownership repair need no private journal. */
    if(version==3u){
        format_le32(super,inodes);format_le16(super+6,imap);
        format_le16(super+8,(uint32_t)zmap);format_le16(super+10,(uint32_t)first);format_le16(super+12,shift);
        format_le32(super+16,(uint32_t)native_file_limit(bs,4u,zs));format_le32(super+20,(uint32_t)zones);
        format_le16(super+24,0x4d5au);format_le16(super+28,bs);
    }else{
        format_le16(super,inodes);format_le16(super+2,version==1u?(uint32_t)zones:0u);
        format_le16(super+4,imap);format_le16(super+6,(uint32_t)zmap);
        format_le16(super+8,(uint32_t)first);format_le16(super+10,shift);
        format_le32(super+12,(uint32_t)native_file_limit(bs,version==1u?2u:4u,zs));
        format_le16(super+16,version==1u?(short_names?0x137fu:0x138fu):(short_names?0x2468u:0x2478u));
        format_le16(super+18,1u); /* MINIX_VALID_FS */
        if(version==2u)format_le32(super+20,(uint32_t)zones);
    }
    rc=ifs_fs_host_write_bytes_v2(h,1024u,super,sizeof(super));
    if(rc!=IFS_FS_OK)return rc;
    if(h->flush(h->context)!=0) {
        memset(super,0,sizeof(super));
        (void)ifs_fs_host_write_bytes_v2(h,1024u,super,sizeof(super));
        (void)h->flush(h->context);
        return IFS_FS_IO_ERROR;
    }
    uint32_t observed=0u;
    rc=probe(h,&observed);
    return rc!=IFS_FS_OK?rc:observed==version?IFS_FS_OK:IFS_FS_CORRUPT;
}
static int guarded_format_v3(const IfsFsHostRuntimeV2 *h,uint32_t variant,
                     const char *label,uint32_t flags)
{
    if (!v2_enter_operation()) return IFS_FS_BUSY;
    return v2_leave_operation(format_v3(h,variant,label,flags));
}

#endif /* hosted format */

#if !defined(IFS_MINIX_FIRMWARE_BUILD)
static int minix_default_profile(IfsFsFormatProfileV2 *p)
{
    if(!p||p->structure_bytes<sizeof(*p))return IFS_FS_INVALID;
    *p=(IfsFsFormatProfileV2){.structure_bytes=sizeof(*p),.format_variant=3,.probe_variant=3,
        .minimum_bytes=65536u,.recommended_bytes=UINT64_C(16777216),
        .maximum_bytes=0,.layout=IFS_FS_LAYOUT_MULTI_EXTENT};
    return IFS_FS_OK;
}
static const IfsFsFormatProfileOpsV2 format_profile={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(format_profile),IFS_FS_GROUP_FORMAT_PROFILE,0,IFS_FS_FORMAT_PROFILE_DEFAULT},
    .get_default=minix_default_profile
};
#endif
static const IfsFsVolumeOpsV2 volume_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsVolumeOpsV2),
             IFS_FS_GROUP_VOLUME,0u,
             IFS_FS_VOLUME_QUERY|IFS_FS_VOLUME_SYNC
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
             |IFS_FS_VOLUME_FORMAT|IFS_FS_VOLUME_CHECK|IFS_FS_VOLUME_REPAIR
#endif
    },
    .query=guarded_volume_query,.sync=guarded_volume_sync
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
    ,.format=guarded_format_v3,.check=guarded_check,.repair=guarded_repair
#endif
};
/* Report real native ownership and mode, never synthetic POSIX defaults.
 * Minix disk versions differ in ownership width and have no birth time. */
static uint32_t md_u16(const uint8_t *p){return (uint32_t)p[0]|((uint32_t)p[1]<<8);}
static uint32_t md_u32(const uint8_t *p){return md_u16(p)|(md_u16(p+2)<<16);}
static int metadata_get(void *volume,const char *path,IfsFsMetadataV2 *out)
{
    if(!out || out->structure_bytes<sizeof(*out))return IFS_FS_INVALID;
    if(!v2_enter_operation())return IFS_FS_BUSY;
    if(!live(volume))return v2_leave_operation(IFS_FS_INVALID);
    last_read_error=IFS_FS_OK;
    IfsMinixInode inode;int rc=resolve(path,&inode,NULL,NULL);
    if(rc)return v2_leave_operation(rc);
    uint8_t raw[64];uint64_t pos=(uint64_t)session.media.inode_table_block*session.media.block_bytes+
        (uint64_t)(inode.inode_number-1)*session.media.inode_bytes;
    rc=ifs_fs_host_read_bytes_v2(&session.host,pos,raw,session.media.inode_bytes);
    if(rc)return v2_leave_operation(rc);
    *out=(IfsFsMetadataV2){.structure_bytes=sizeof(*out),
        .mask=IFS_FS_METADATA_MODE|IFS_FS_METADATA_OWNER|IFS_FS_METADATA_GROUP|IFS_FS_METADATA_MODIFIED,
        .mode=inode.mode,.owner=inode.uid,.group=inode.gid};
    if(session.media.version==1u)out->modified_ns=(int64_t)md_u32(raw+8)*INT64_C(1000000000);
    else{
        out->mask|=IFS_FS_METADATA_ACCESSED|IFS_FS_METADATA_CHANGED;
        out->accessed_ns=(int64_t)md_u32(raw+12)*INT64_C(1000000000);
        out->modified_ns=(int64_t)md_u32(raw+16)*INT64_C(1000000000);
        out->changed_ns=(int64_t)md_u32(raw+20)*INT64_C(1000000000);
    }
    return v2_leave_operation(IFS_FS_OK);
}
static int is_device_property(const char *key)
{
    const char *expected=IFS_FS_DEVICE_PROPERTY;
    while(*key&&*expected&&*key==*expected){++key;++expected;}
    return *key==*expected;
}
static int device_get(void *volume,const char *path,const char *key,void *data,uint32_t capacity,uint32_t *bytes)
{
    if(!key||!bytes||(!data&&capacity))return IFS_FS_INVALID;
    *bytes=0;
    if(!v2_enter_operation())return IFS_FS_BUSY;
    if(!live(volume))return v2_leave_operation(IFS_FS_INVALID);
    if(!is_device_property(key))return v2_leave_operation(IFS_FS_NOT_FOUND);
    IfsMinixInode inode;last_read_error=IFS_FS_OK;
    int rc=resolve(path,&inode,NULL,NULL);if(rc)return v2_leave_operation(rc);
    if((inode.mode&0xf000u)!=0020000u&&(inode.mode&0xf000u)!=0060000u)return v2_leave_operation(IFS_FS_NOT_FOUND);
    *bytes=sizeof(IfsFsDeviceNumberV2);if(capacity<*bytes)return v2_leave_operation(IFS_FS_NO_SPACE);
    IfsFsDeviceNumberV2 dev={.major_number=(inode.zone[0]>>8)&255u,.minor_number=inode.zone[0]&255u};
    memcpy(data,&dev,sizeof(dev));return v2_leave_operation(IFS_FS_OK);
}
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
static int metadata_set_impl(void *volume,const char *path,const IfsFsMetadataV2 *m)
{
    int rc=mut_allowed(volume);if(rc)return rc;
    if(!m||m->structure_bytes<sizeof(*m)||!m->mask||(m->mask&~IFS_FS_METADATA_ALL))return IFS_FS_INVALID;
    if(m->mask&(IFS_FS_METADATA_CREATED|IFS_FS_METADATA_ATTRIBUTES))return IFS_FS_UNSUPPORTED;
    if(session.media.version==1u&&(m->mask&(IFS_FS_METADATA_ACCESSED|IFS_FS_METADATA_CHANGED)))return IFS_FS_UNSUPPORTED;
    IfsMinixInode node;last_read_error=IFS_FS_OK;
    rc=resolve(path,&node,NULL,NULL);if(rc)return rc;
    if((m->mask&IFS_FS_METADATA_MODE)&&(m->mode>65535u||(m->mode&0xf000u)!=(node.mode&0xf000u)))return IFS_FS_INVALID;
    if((m->mask&IFS_FS_METADATA_OWNER)&&m->owner>65535u)return IFS_FS_INVALID;
    if((m->mask&IFS_FS_METADATA_GROUP)&&m->group>(session.media.version==1u?255u:65535u))return IFS_FS_INVALID;
    int64_t times[3]={m->modified_ns,m->accessed_ns,m->changed_ns};
    uint32_t bits[3]={IFS_FS_METADATA_MODIFIED,IFS_FS_METADATA_ACCESSED,IFS_FS_METADATA_CHANGED};
    for(unsigned i=0;i<3;++i)if((m->mask&bits[i])&&(times[i]<0||times[i]/INT64_C(1000000000)>UINT32_MAX))return IFS_FS_INVALID;
    Mutation *t=mut_begin();if(!t)return IFS_FS_NO_MEMORY;
    MutPatch *p;uint8_t *raw;
    rc=mut_inode(t,node.inode_number,&p,&raw);
    if(!rc){
        if(m->mask&IFS_FS_METADATA_MODE)mut_put16(raw,m->mode);
        if(m->mask&IFS_FS_METADATA_OWNER)mut_put16(raw+(session.media.version==1u?2u:4u),m->owner);
        if(m->mask&IFS_FS_METADATA_GROUP){if(session.media.version==1u)raw[12]=(uint8_t)m->group;else mut_put16(raw+6,m->group);}
        for(unsigned i=0;i<3;++i)if(m->mask&bits[i]){
            unsigned offset=session.media.version==1u?8u:(i==0?16u:i==1?12u:20u);
            mut_put32(raw+offset,(uint32_t)(times[i]/INT64_C(1000000000)));
        }
        p->dirty=1;
    }
    return mut_finish(t,rc);
}
static int guarded_metadata_set(void *v,const char *path,const IfsFsMetadataV2 *m)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(metadata_set_impl(v,path,m));}
static int device_set_impl(void *volume,const char *path,const char *key,const void *data,uint32_t bytes,uint32_t flags)
{
    int rc=mut_allowed(volume);if(rc)return rc;
    if(!key||!data||flags||bytes!=sizeof(IfsFsDeviceNumberV2))return IFS_FS_INVALID;
    if(!is_device_property(key))return IFS_FS_UNSUPPORTED;
    IfsFsDeviceNumberV2 dev;memcpy(&dev,data,sizeof(dev));
    if(dev.major_number>255u||dev.minor_number>255u)return IFS_FS_INVALID;
    IfsMinixInode node;last_read_error=IFS_FS_OK;
    rc=resolve(path,&node,NULL,NULL);if(rc)return rc;
    if((node.mode&0xf000u)!=0020000u&&(node.mode&0xf000u)!=0060000u)return IFS_FS_INVALID;
    Mutation *t=mut_begin();if(!t)return IFS_FS_NO_MEMORY;
    MutPatch *p;uint8_t *raw;
    rc=mut_inode(t,node.inode_number,&p,&raw);
    if(!rc){mut_setptr(mut_rootptr(raw,0),(dev.major_number<<8)|dev.minor_number);p->dirty=1;}
    return mut_finish(t,rc);
}
static int guarded_device_set(void *v,const char *p,const char *k,const void *d,uint32_t n,uint32_t f)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(device_set_impl(v,p,k,d,n,f));}
#endif
static int guarded_readlink(void *volume,const char *path,char *out,uint32_t cap,uint32_t *bytes)
{
    if(!bytes||(!out&&cap))return IFS_FS_INVALID;
    *bytes=0;if(!v2_enter_operation())return IFS_FS_BUSY;
    if(!live(volume))return v2_leave_operation(IFS_FS_INVALID);
    IfsMinixInode node;last_read_error=IFS_FS_OK;
    int rc=resolve(path,&node,NULL,NULL);if(rc)return v2_leave_operation(rc);
    if((node.mode&0xf000u)!=IFS_MINIX_MODE_SYMLINK)return v2_leave_operation(IFS_FS_INVALID);
    *bytes=node.size_bytes;
    if(cap<=node.size_bytes)return v2_leave_operation(IFS_FS_NO_SPACE);
    if(native()->read(&session.media,&node,0,out,node.size_bytes))return v2_leave_operation(last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT);
    out[node.size_bytes]=0;return v2_leave_operation(IFS_FS_OK);
}
static const IfsFsMetadataOpsV2 metadata_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(metadata_ops),
             IFS_FS_GROUP_METADATA,0u,IFS_FS_META_GET_MODE|IFS_FS_META_GET_TIMES|IFS_FS_META_READLINK|IFS_FS_META_GET_XATTR
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
        |IFS_FS_META_HARDLINK|IFS_FS_META_SYMLINK|IFS_FS_META_SET_MODE|IFS_FS_META_SET_TIMES|IFS_FS_META_SET_XATTR
#endif
    },
    .get=metadata_get,.readlink=guarded_readlink,.get_xattr=device_get
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
    ,.symlink=guarded_symlink,.hardlink=guarded_hardlink,.set=guarded_metadata_set,.set_xattr=guarded_device_set
#endif
};

static const IfsFsGroupHeaderV2 *query_group(
    uint32_t id,uint32_t minimum,uint32_t maximum)
{
    if(minimum>IFS_FS_GROUP_ABI_V2 || maximum<IFS_FS_GROUP_ABI_V2)
        return NULL;
    if(id==IFS_FS_GROUP_CORE)return &core.base.header;
    if(id==IFS_FS_GROUP_VOLUME)return &volume_ops.header;
    if(id==IFS_FS_GROUP_DEFRAG)return &defrag_map_ops.header;
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
    if(id==IFS_FS_GROUP_ALLOCATION)return &allocation_group.header;
    if(id==IFS_FS_GROUP_HANDLES)return &handles_ops.header;
    if(id==IFS_FS_GROUP_FORMAT_PROFILE)return &format_profile.header;
#endif
    if(id==IFS_FS_GROUP_METADATA)return &metadata_ops.header;
    return NULL;
}
__attribute__((used,retain,section(".ifsmeta")))
static const char identity[]="IFS-MODULE:minix3:common2";
static const IfsPartitionModuleV2 api = {
    {
    IFS_FS_COMMON_ABI_V2,sizeof(IfsPartitionModuleV2),"minix3",
#if defined(IFS_MINIX_FIRMWARE_BUILD)
    IFS_FS_PROFILE_FREESTANDING|IFS_FS_PROFILE_FIRMWARE,
#else
    (IFS_FS_PROFILE_HOSTED | IFS_FS_PROFILE_FREESTANDING | IFS_FS_PROFILE_FIRMWARE),
#endif
    IFS_FS_GROUP_BIT(IFS_FS_GROUP_CORE)|
        IFS_FS_GROUP_BIT(IFS_FS_GROUP_VOLUME)|
        IFS_FS_GROUP_BIT(IFS_FS_GROUP_DEFRAG)|
#if !defined(IFS_MINIX_FIRMWARE_BUILD)
        IFS_FS_GROUP_BIT(IFS_FS_GROUP_ALLOCATION)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_HANDLES)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_FORMAT_PROFILE)|
#endif
        IFS_FS_GROUP_BIT(IFS_FS_GROUP_METADATA),query_group
},
    IFS_PARTITION_PROVIDER_V2
};
__attribute__((visibility("default")))
const IfsFsModuleApiV2 *infiltrator_filesystem_api_v2(void)
{
    return &api.base;
}
