/* SPDX-License-Identifier: GPL-3.0-or-later
 * Native Minix ownership verification and conservative repair.
 * Derive allocation from raw reachable inodes, not from a potentially
 * damaged allocation bitmap. Never discard an ambiguous live inode or
 * select an arbitrary owner of a crosslinked zone.
 */
typedef struct {
    uint8_t raw[64];
    uint32_t size;
    uint16_t mode;
} CheckNode;
typedef struct {
    uint8_t *imap,*zmap,*seen,*owned;
    uint32_t *refs,*parent,*queue;
    uint32_t count;
    uint64_t errors;
    Mutation *tx;
} MinixCheck;
static int mc_bit(const uint8_t *p,uint32_t i)
{return (p[i/8u]&(1u<<(i%8u)))!=0;}
static void mc_mark(uint8_t *p,uint32_t i)
{p[i/8u]|=(uint8_t)(1u<<(i%8u));}
static int mc_node(uint32_t id,CheckNode *n)
{
    const IfsMinixVolume *v=&session.media;
    if(!id||id>v->inode_count)return IFS_FS_CORRUPT;
    uint64_t at=(uint64_t)v->inode_table_block*v->block_bytes+
        (uint64_t)(id-1u)*v->inode_bytes;
    int rc=ifs_fs_host_read_bytes_v2(&session.host,at,n->raw,v->inode_bytes);
    if(rc)return rc;
    n->mode=(uint16_t)mut_get16(n->raw);
    n->size=mut_size(n->raw);
    return IFS_FS_OK;
}
static int mc_payload(unsigned mode)
{return mode==0040000u||mode==0100000u||mode==0120000u;}
static int mc_type(unsigned mode)
{return mc_payload(mode)||mode==0020000u||mode==0060000u||mode==0010000u||mode==0140000u;}
static int mc_cancel(void)
{return session.host.cancelled&&session.host.cancelled(session.host.context);}
static int mc_claim(MinixCheck *c,uint32_t z,unsigned level,uint64_t valid,int dense)
{
    const IfsMinixVolume *v=&session.media;
    if(!z)return dense&&valid?IFS_FS_CORRUPT:IFS_FS_OK;
    if(mc_cancel())return IFS_FS_BUSY;
    if(!valid||z<v->first_data_zone||z>=v->zone_count)return IFS_FS_CORRUPT;
    uint32_t bit=z-v->first_data_zone+1u;
    if(mc_bit(c->owned,bit))return IFS_FS_CORRUPT;
    mc_mark(c->owned,bit);
    if(!level)return IFS_FS_OK;
    uint8_t block[4096];uint32_t fan=v->block_bytes/mut_width();
    int rc=ifs_fs_host_read_bytes_v2(&session.host,(uint64_t)z*v->block_bytes,block,v->block_bytes);
    if(rc)return rc;
    uint64_t span=1;for(unsigned i=1;i<level;++i)span*=fan;
    for(uint32_t i=0;i<fan;++i){
        uint64_t off=(uint64_t)i*span,left=valid>off?valid-off:0;
        if(left>span)left=span;
        rc=mc_claim(c,mut_ptr(block+i*mut_width()),level-1,left,dense);
        if(rc)return rc;
    }
    return IFS_FS_OK;
}
/* Bitmap-independent native lookup used only after the ownership walk
 * has validated this inode's entire tree. */
static int mc_data(CheckNode *n,uint64_t k,uint32_t *zone)
{
    const IfsMinixVolume *v=&session.media;
    uint64_t fan=v->block_bytes/mut_width(),ix[3]={0};unsigned level=0,slot;
    if(k<7u)slot=(unsigned)k;
    else if((k-=7u)<fan){slot=7u;level=1;ix[0]=k;}
    else if((k-=fan)<fan*fan){slot=8u;level=2;ix[0]=k/fan;ix[1]=k%fan;}
    else if(v->version!=1u&&(k-=fan*fan)<fan*fan*fan){
        slot=9u;level=3;ix[0]=k/(fan*fan);ix[1]=(k/fan)%fan;ix[2]=k%fan;
    }else return IFS_FS_CORRUPT;
    uint32_t z=mut_ptr(mut_rootptr(n->raw,slot));
    for(unsigned i=0;i<level;++i){
        if(z<v->first_data_zone||z>=v->zone_count)return IFS_FS_CORRUPT;
        uint8_t raw[4];int rc=ifs_fs_host_read_bytes_v2(&session.host,
            (uint64_t)z*v->block_bytes+ix[i]*mut_width(),raw,mut_width());
        if(rc)return rc;
        z=mut_ptr(raw);
    }
    if(z<v->first_data_zone||z>=v->zone_count)return IFS_FS_CORRUPT;
    *zone=z;return IFS_FS_OK;
}
static int mc_ref(MinixCheck *c,uint32_t id,uint32_t parent)
{
    const IfsMinixVolume *v=&session.media;
    if(!id||id>v->inode_count||c->refs[id]==UINT32_MAX)return IFS_FS_CORRUPT;
    ++c->refs[id];
    if(mc_bit(c->seen,id)){
        /* A directory may be named by exactly one parent; dot entries
         * are counted separately and never traverse the graph. */
        if(parent&&c->parent[id])return IFS_FS_CORRUPT;
        return IFS_FS_OK;
    }
    CheckNode n;int rc=mc_node(id,&n);if(rc)return rc;
    unsigned mode=n.mode&0xf000u;
    if(!mc_type(mode)||n.size>v->max_file_bytes)return IFS_FS_CORRUPT;
    if(mode==0040000u){if(!parent)return IFS_FS_CORRUPT;c->parent[id]=parent;}
    mc_mark(c->seen,id);
    if(c->count>=v->inode_count)return IFS_FS_CORRUPT;
    c->queue[c->count++]=id;return IFS_FS_OK;
}
static int mc_dot(MinixCheck *c,uint32_t block,uint32_t off,uint32_t actual,uint32_t expected)
{
    if(actual!=expected){
        ++c->errors;
        if(c->tx){
            MutPatch *p;int rc=mut_patch(c->tx,block,&p);if(rc)return rc;
            if(mut_dirprefix()==4u)mut_put32(p->after+off,expected);
            else mut_put16(p->after+off,expected);
            p->dirty=1;
        }
    }
    if(c->refs[expected]==UINT32_MAX)return IFS_FS_CORRUPT;
    ++c->refs[expected];return IFS_FS_OK;
}
static int mc_walk(MinixCheck *c,uint32_t id)
{
    const IfsMinixVolume *v=&session.media;
    CheckNode n;int rc=mc_node(id,&n);if(rc)return rc;
    unsigned mode=n.mode&0xf000u;
    if(!mc_payload(mode))return n.size?IFS_FS_CORRUPT:IFS_FS_OK;
    uint64_t left=((uint64_t)n.size+v->block_bytes-1u)/v->block_bytes,span=1;
    unsigned slots=v->version==1u?9u:10u;
    for(unsigned i=0;i<slots;++i){
        unsigned level=i<7u?0u:i-6u;
        if(level)span*=v->block_bytes/mut_width();
        uint64_t take=left<span?left:span;
        rc=mc_claim(c,mut_ptr(mut_rootptr(n.raw,i)),level,take,mode==0040000u);
        if(rc)return rc;
        left-=take;
    }
    if(left)return IFS_FS_CORRUPT;
    if(mode!=0040000u)return IFS_FS_OK;
    const uint32_t width=v->directory_bytes,prefix=mut_dirprefix();
    if(n.size<2u*width||n.size%width)return IFS_FS_CORRUPT;
    uint8_t block[4096];uint32_t bs=v->block_bytes;
    for(uint64_t pos=0;pos<n.size;pos+=bs){
        if(mc_cancel())return IFS_FS_BUSY;
        uint32_t z;rc=mc_data(&n,pos/bs,&z);if(rc)return rc;
        rc=ifs_fs_host_read_bytes_v2(&session.host,(uint64_t)z*bs,block,bs);if(rc)return rc;
        uint32_t used=(uint32_t)((uint64_t)n.size-pos<bs?(uint64_t)n.size-pos:bs);
        for(uint32_t off=0;off<used;off+=width){
            const uint8_t *d=block+off;uint32_t child=mut_dirid(d);
            const uint8_t *name=d+prefix;unsigned len=0;
            while(len<v->name_bytes&&name[len])++len;
            if(pos+off<2u*width){
                unsigned dot=(pos+off==0)?1u:2u;
                if(len!=dot||name[0]!='.'||(dot==2u&&name[1]!='.'))return IFS_FS_CORRUPT;
                rc=mc_dot(c,z,off,child,dot==1u?id:c->parent[id]);if(rc)return rc;
                continue;
            }
            if(!child)continue;
            if(!len||(len==1u&&name[0]=='.')||(len==2u&&name[0]=='.'&&name[1]=='.'))return IFS_FS_CORRUPT;
            for(unsigned k=0;k<len;++k)if(name[k]=='/')return IFS_FS_CORRUPT;
            rc=mc_ref(c,child,id);if(rc)return rc;
        }
    }
    return IFS_FS_OK;
}
/* Repair deliberately refuses an unreachable inode with retained native
 * contents: neither discarding it nor guessing a parent is safe. Empty
 * unreferenced inode slots and stray zone bits are unambiguous. */
static int mc_scan(void *volume,uint32_t flags,uint64_t *errors,int repair)
{
    if(!errors)return IFS_FS_INVALID;
    *errors=0;
    if(!live(volume)||flags)return IFS_FS_INVALID;
    if(session.reloc_state==2||session.reloc_plan)return IFS_FS_BUSY;
    if(repair&&(!session.host.write_at||!session.host.flush||
       (session.host.capabilities&IFS_FS_HOST_READ_ONLY)))return IFS_FS_ACCESS;
    const IfsMinixVolume *v=&session.media;const IfsFsHostRuntimeV2 *h=&session.host;
    const size_t ib=(size_t)v->inode_count/8u+1u,zb=(size_t)(v->zone_count-v->first_data_zone)/8u+1u;
    const uint64_t words=(uint64_t)v->inode_count+1u;
    if(words>SIZE_MAX/sizeof(uint32_t))return IFS_FS_NO_MEMORY;
    MinixCheck c={0};int rc=IFS_FS_NO_MEMORY;
    c.imap=h->allocate(h->context,ib);c.zmap=h->allocate(h->context,zb);
    c.seen=h->allocate(h->context,ib);c.owned=h->allocate(h->context,zb);
    c.refs=h->allocate(h->context,(size_t)words*sizeof(uint32_t));
    c.parent=h->allocate(h->context,(size_t)words*sizeof(uint32_t));
    c.queue=h->allocate(h->context,(size_t)words*sizeof(uint32_t));
    if(repair)c.tx=mut_begin();
    if(!c.imap||!c.zmap||!c.seen||!c.owned||!c.refs||!c.parent||!c.queue||(repair&&!c.tx))goto done;
    memset(c.seen,0,ib);memset(c.owned,0,zb);
    memset(c.refs,0,(size_t)words*sizeof(uint32_t));memset(c.parent,0,(size_t)words*sizeof(uint32_t));
    rc=ifs_fs_host_read_bytes_v2(h,(uint64_t)2u*v->block_bytes,c.imap,(uint32_t)ib);
    if(!rc)rc=ifs_fs_host_read_bytes_v2(h,(uint64_t)(2u+v->bitmap_inode_blocks)*v->block_bytes,c.zmap,(uint32_t)zb);
    if(rc)goto done;
    mc_mark(c.seen,0);mc_mark(c.owned,0);mc_mark(c.seen,1);
    c.parent[1]=1;c.queue[c.count++]=1;
    for(uint32_t i=0;i<c.count;++i){rc=mc_walk(&c,c.queue[i]);if(rc)goto done;}
    for(uint32_t id=1;id<=v->inode_count;++id){
        if(mc_cancel()){rc=IFS_FS_BUSY;goto done;}
        int expected=mc_bit(c.seen,id),actual=mc_bit(c.imap,id);
        if(actual&&!expected){
            CheckNode n;rc=mc_node(id,&n);if(rc)goto done;
            int nonzero=0;
            for(unsigned i=0;i<v->inode_bytes;++i)if(n.raw[i]){nonzero=1;break;}
            if(nonzero){rc=IFS_FS_CORRUPT;goto done;}
        }
        if(expected!=actual){
            ++c.errors;
            if(repair){int used;rc=mut_bit(c.tx,0,id,expected?1:-1,&used);if(rc)goto done;}
        }
        if(expected){
            CheckNode n;rc=mc_node(id,&n);if(rc)goto done;
            if(!c.refs[id]||c.refs[id]>mut_linkmax()){rc=IFS_FS_CORRUPT;goto done;}
            if(mut_links(n.raw)!=c.refs[id]){
                ++c.errors;
                if(repair){MutPatch *p;uint8_t *raw;rc=mut_inode(c.tx,id,&p,&raw);if(rc)goto done;
                    mut_setlinks(raw,c.refs[id]);p->dirty=1;}
            }
        }
    }
    if(!mc_bit(c.imap,0)){++c.errors;if(repair){int old;rc=mut_bit(c.tx,0,0,1,&old);if(rc)goto done;}}
    for(uint32_t bit=0;bit<=v->zone_count-v->first_data_zone;++bit){
        int expected=mc_bit(c.owned,bit),actual=mc_bit(c.zmap,bit);
        if(expected==actual)continue;
        ++c.errors;
        if(repair){int old;rc=mut_bit(c.tx,1,bit,expected?1:-1,&old);if(rc)goto done;}
    }
    if(repair){
        rc=mut_commit(c.tx);if(rc)goto done;
        rc=count_free_zones(v,h,&session.verified_free_zones);if(rc)goto done;
        session.write_fault=0;
    }
    *errors=c.errors;rc=IFS_FS_OK;
done:
    if(rc==IFS_FS_CORRUPT)*errors=c.errors+1;
    if(c.tx){mut_release(c.tx);h->release(h->context,c.tx);}
    if(c.imap)h->release(h->context,c.imap);
    if(c.zmap)h->release(h->context,c.zmap);
    if(c.seen)h->release(h->context,c.seen);
    if(c.owned)h->release(h->context,c.owned);
    if(c.refs)h->release(h->context,c.refs);
    if(c.parent)h->release(h->context,c.parent);
    if(c.queue)h->release(h->context,c.queue);
    return rc;
}
static int guarded_check(void *v,uint32_t flags,uint64_t *errors)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(mc_scan(v,flags,errors,0));}
static int guarded_repair(void *v,uint32_t flags,uint64_t *repairs)
{if(!v2_enter_operation())return IFS_FS_BUSY;return v2_leave_operation(mc_scan(v,flags,repairs,1));}
