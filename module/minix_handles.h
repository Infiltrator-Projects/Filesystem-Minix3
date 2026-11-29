/* SPDX-License-Identifier: GPL-3.0-or-later
 * Open objects are inode identities, never cached pathnames. All handle
 * operations share the provider gate and the native staged writer.
 */
static MinixHandle *mh_find(void *volume,void *token,int directory)
{
    if(!live(volume)||!token)return NULL;
    for(MinixHandle *h=handles;h;h=h->next)
        if(h->token==(uintptr_t)token&&h->directory==directory)return h;
    return NULL;
}
static MinixHandle *mh_new(void)
{
    if(handle_generation==UINTPTR_MAX)return NULL;
    MinixHandle *h=session.host.allocate(session.host.context,sizeof(*h));
    if(h){memset(h,0,sizeof(*h));h->token=++handle_generation;}
    return h;
}
static int mh_publish(MinixHandle *h,void **out,uint32_t id,uint32_t flags,int directory)
{
    h->inode=id;h->flags=flags;h->directory=directory;
    h->next=handles;handles=h;*out=(void*)h->token;return IFS_FS_OK;
}
static int mh_open(void *v,const char *path,uint32_t flags,void **out)
{
    if(!out)return IFS_FS_INVALID;
    *out=NULL;
    if(!live(v)||!path||!ifs_fs_open_flags_valid(flags))return IFS_FS_INVALID;
    int rc=IFS_FS_OK;
    if(flags&IFS_FS_OPEN_WRITE){rc=mut_allowed(v);if(rc)return rc;}
    MinixHandle *h=mh_new();if(!h)return IFS_FS_NO_MEMORY;
    IfsMinixInode n;last_read_error=IFS_FS_OK;
    rc=resolve_mode(path,&n,NULL,NULL,1,(flags&IFS_FS_OPEN_NOFOLLOW)!=0);
    if(rc==IFS_FS_NOT_FOUND&&(flags&IFS_FS_OPEN_CREATE)){
        rc=create_node(v,path,IFS_FS_ENTRY_FILE,NULL);
        if(!rc)rc=resolve_mode(path,&n,NULL,NULL,1,(flags&IFS_FS_OPEN_NOFOLLOW)!=0);
    }else if(!rc&&(flags&IFS_FS_OPEN_EXCLUSIVE))rc=IFS_FS_EXISTS;
    if(!rc&&(n.mode&0xf000u)!=IFS_MINIX_MODE_REGULAR)rc=IFS_FS_INVALID;
    if(!rc&&(flags&IFS_FS_OPEN_TRUNCATE))rc=truncate_file(v,path,0);
    if(rc){session.host.release(session.host.context,h);return rc;}
    return mh_publish(h,out,n.inode_number,flags,0);
}
static int mh_open_dir(void *v,const char *path,void **out)
{
    if(!out)return IFS_FS_INVALID;
    *out=NULL;
    if(!live(v))return IFS_FS_INVALID;
    IfsMinixInode n;last_read_error=IFS_FS_OK;
    int rc=resolve_follow(path,&n);if(rc)return rc;
    if((n.mode&0xf000u)!=IFS_MINIX_MODE_DIRECTORY)return IFS_FS_INVALID;
    MinixHandle *h=mh_new();if(!h)return IFS_FS_NO_MEMORY;
    return mh_publish(h,out,n.inode_number,0,1);
}
static int mh_close(void *v,void *token,int directory)
{
    MinixHandle *h=mh_find(v,token,directory);if(!h)return IFS_FS_INVALID;
    int others=0;
    for(MinixHandle *p=handles;p;p=p->next)if(p!=h&&p->inode==h->inode){others=1;break;}
    if(!others){
        IfsMinixInode n;last_read_error=IFS_FS_OK;
        int rc=mut_fetch(h->inode,&n);if(rc)return rc;
        uint8_t raw[64];const IfsMinixVolume *m=&session.media;
        rc=ifs_fs_host_read_bytes_v2(&session.host,(uint64_t)m->inode_table_block*m->block_bytes+
             (uint64_t)(h->inode-1)*m->inode_bytes,raw,m->inode_bytes);
        if(rc)return rc;
        if(!mut_links(raw)){
            rc=mut_allowed(v);if(rc)return rc;
            Mutation *t=mut_begin();if(!t)return IFS_FS_NO_MEMORY;
            MutPatch *p;uint8_t *r;
            rc=mut_inode(t,h->inode,&p,&r);
            if(!rc){rc=mut_reclaim(t,&n,r);p->dirty=1;}
            rc=mut_finish(t,rc);if(rc)return rc;
        }
    }
    MinixHandle **p=&handles;while(*p!=h)p=&(*p)->next;
    *p=h->next;session.host.release(session.host.context,h);return IFS_FS_OK;
}
static int mh_pread(void *v,void *token,uint64_t offset,void *data,uint32_t cap,uint32_t *bytes)
{
    if(!bytes||(!data&&cap))return IFS_FS_INVALID;
    *bytes=0;
    MinixHandle *h=mh_find(v,token,0);if(!h)return IFS_FS_INVALID;
    if(!(h->flags&IFS_FS_OPEN_READ))return IFS_FS_ACCESS;
    IfsMinixInode n;last_read_error=IFS_FS_OK;
    int rc=mut_fetch(h->inode,&n);if(rc)return rc;
    if(offset>=n.size_bytes||!cap)return IFS_FS_OK;
    if(cap>n.size_bytes-offset)cap=(uint32_t)(n.size_bytes-offset);
    if(native()->read(&session.media,&n,offset,data,cap))return last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;
    *bytes=cap;return IFS_FS_OK;
}
static int mh_modify(void *v,MinixHandle *h,uint64_t at,const void *data,uint32_t length,int resize)
{
    if(!h)return IFS_FS_INVALID;
    if(!(h->flags&IFS_FS_OPEN_WRITE))return IFS_FS_ACCESS;
    int rc=mut_allowed(v);if(rc)return rc;
    Mutation *t=mut_begin();if(!t)return IFS_FS_NO_MEMORY;
    MutPatch *p;uint8_t *raw;
    rc=mut_inode(t,h->inode,&p,&raw);
    if(!rc)rc=resize?mut_resize(t,raw,at):mut_write(t,raw,at,data,length);
    if(!rc){mut_time(raw);p->dirty=1;}
    return mut_finish(t,rc);
}
static int mh_next(void *v,void *token,IfsFsEntryV2 *out)
{
    MinixHandle *h=mh_find(v,token,1);if(!h)return IFS_FS_INVALID;
    IfsMinixInode dir,node;last_read_error=IFS_FS_OK;
    int rc=mut_fetch(h->inode,&dir);if(rc)return rc;
    for(;;){
        IfsMinixDirent e;rc=native()->entry(&session.media,&dir,h->index,&e);
        if(rc)return rc==1?IFS_FS_END:last_read_error!=IFS_FS_OK?last_read_error:IFS_FS_CORRUPT;
        if(!strcmp(e.name,".")||!strcmp(e.name,"..")){++h->index;continue;}
        rc=mut_fetch(e.inode_number,&node);if(rc)return rc;
        rc=fill(out,&node,e.name,(uint32_t)strlen(e.name));if(!rc)++h->index;
        return rc;
    }
}
static int gh_open(void *v,const char *p,uint32_t f,void **out)
{if(out)*out=NULL;if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(mh_open(v,p,f,out));}
static int gh_close(void *v,void *h)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(mh_close(v,h,0));}
static int gh_read(void *v,void *h,uint64_t at,void *d,uint32_t cap,uint32_t *n)
{if(n)*n=0;if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(mh_pread(v,h,at,d,cap,n));}
static int gh_write(void *v,void *token,uint64_t at,const void *d,uint32_t len,uint32_t *n)
{
    if(!n||(!d&&len))return IFS_FS_INVALID;
    *n=0;if(!v2_enter_operation())return IFS_FS_BUSY;
    MinixHandle *h=mh_find(v,token,0);
    int rc=!h?IFS_FS_INVALID:!(h->flags&IFS_FS_OPEN_WRITE)?IFS_FS_ACCESS:!len?IFS_FS_OK:mh_modify(v,h,at,d,len,0);
    if(!rc)*n=len;
    return v2_leave_operation(rc);
}
static int gh_resize(void *v,void *h,uint64_t n)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(mh_modify(v,mh_find(v,h,0),n,NULL,0,1));}
static int gh_sync(void *v,void *h,uint32_t flags)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(!mh_find(v,h,0)||(flags&~IFS_FS_SYNC_ALL)?IFS_FS_INVALID:volume_sync(v));}
static int gh_open_dir(void *v,const char *p,void **h)
{if(h)*h=NULL;if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(mh_open_dir(v,p,h));}
static int gh_next(void *v,void *h,IfsFsEntryV2 *out)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(mh_next(v,h,out));}
static int gh_close_dir(void *v,void *h)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(mh_close(v,h,1));}
static const IfsFsHandlesV2 handles_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(handles_ops),IFS_FS_GROUP_HANDLES,0,IFS_FS_HANDLE_ALL},
    .open=gh_open,.close=gh_close,.pread=gh_read,.pwrite=gh_write,.resize=gh_resize,.sync=gh_sync,
    .open_dir=gh_open_dir,.next_dir=gh_next,.close_dir=gh_close_dir
};
