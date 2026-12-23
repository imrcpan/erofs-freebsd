/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * FreeBSD inode page-cache sharing for EROFS.
 *
 * The shared object is a real VM object, keyed by the on-disk fingerprint,
 * domain id and exact file size.  Its pager owns a mount-independent provider
 * snapshot; vnode objects are only references to the shared object and are
 * never retained by the provider.
 */
#include <sys/cdefs.h>
#include <sys/param.h>
#include <sys/event.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/refcount.h>
#include <sys/rwlock.h>
#include <sys/sf_buf.h>
#include <sys/vnode.h>

#include <vm/vm.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>
#include <vm/vnode_pager.h>

#include <fs/erofs/internal.h>
#include <fs/erofs/xattr.h>

#define EROFS_ISHARE_MAX_FINGERPRINT (1U << 20)
/* KVME_TYPE_SWAP is the stable FreeBSD kinfo object type value. */
#define EROFS_ISHARE_KVME_TYPE_SWAP 3
#define EROFS_ISHARE_READAHEAD	    16

struct erofs_ishare_backend;
struct erofs_ishare_entry;

struct erofs_ishare_backend {
	struct erofs_sb_info *sbi;
	struct erofs_inode inode;
};

struct erofs_ishare_entry {
	LIST_ENTRY(erofs_ishare_entry) link;
	char *key;
	size_t key_len;
	uint64_t size;
	struct erofs_ishare_backend *backend;
	vm_object_t object;
	bool linked;
};

static LIST_HEAD(, erofs_ishare_entry) erofs_ishare_entries =
    LIST_HEAD_INITIALIZER(erofs_ishare_entries);
static struct mtx erofs_ishare_registry_lock;
static struct mtx erofs_ishare_type_lock;
static int erofs_ishare_pager_type = -1;
static bool erofs_ishare_module_unloading;
static u_int erofs_ishare_attach_count;
static u_int erofs_ishare_dealloc_count;

MTX_SYSINIT(erofs_ishare_registry, &erofs_ishare_registry_lock,
    "erofs ishare registry", MTX_DEF);
MTX_SYSINIT(erofs_ishare_type, &erofs_ishare_type_lock,
    "erofs ishare pager type", MTX_DEF);

static int erofs_ishare_getpages(vm_object_t, vm_page_t *, int, int *, int *);
static int erofs_ishare_getpages_async(vm_object_t, vm_page_t *, int, int *,
    int *, pgo_getpages_iodone_t, void *);
static vm_object_t erofs_ishare_alloc(void *, vm_ooffset_t, vm_prot_t,
    vm_ooffset_t, struct ucred *);
static void erofs_ishare_dealloc(vm_object_t);
static void erofs_ishare_putpages(vm_object_t, vm_page_t *, int, int, int *);
static boolean_t erofs_ishare_haspage(vm_object_t, vm_pindex_t, int *, int *);
static int erofs_ishare_populate(vm_object_t, vm_pindex_t, int, vm_prot_t,
    vm_pindex_t *, vm_pindex_t *);
static void erofs_ishare_pageunswapped(vm_page_t);
static void erofs_ishare_update_writecount(vm_object_t, vm_offset_t,
    vm_offset_t);
static void erofs_ishare_release_writecount(vm_object_t, vm_offset_t,
    vm_offset_t);
static void erofs_ishare_set_writeable_dirty(vm_object_t);
static bool erofs_ishare_mightbedirty(vm_object_t);
static void erofs_ishare_getvp(vm_object_t, struct vnode **, bool *);
static void erofs_ishare_freespace(vm_object_t, vm_pindex_t, vm_size_t);
static void erofs_ishare_page_inserted(vm_object_t, vm_page_t);
static void erofs_ishare_page_removed(vm_object_t, vm_page_t);
static boolean_t erofs_ishare_can_alloc_page(vm_object_t, vm_pindex_t);

static struct pagerops erofs_ishare_pagerops = {
	.pgo_kvme_type = EROFS_ISHARE_KVME_TYPE_SWAP,
	.pgo_alloc = erofs_ishare_alloc,
	.pgo_dealloc = erofs_ishare_dealloc,
	.pgo_getpages = erofs_ishare_getpages,
	.pgo_getpages_async = erofs_ishare_getpages_async,
	.pgo_putpages = erofs_ishare_putpages,
	.pgo_haspage = erofs_ishare_haspage,
	.pgo_populate = erofs_ishare_populate,
	.pgo_pageunswapped = erofs_ishare_pageunswapped,
	.pgo_update_writecount = erofs_ishare_update_writecount,
	.pgo_release_writecount = erofs_ishare_release_writecount,
	.pgo_set_writeable_dirty = erofs_ishare_set_writeable_dirty,
	.pgo_mightbedirty = erofs_ishare_mightbedirty,
	.pgo_getvp = erofs_ishare_getvp,
	.pgo_freespace = erofs_ishare_freespace,
	.pgo_page_inserted = erofs_ishare_page_inserted,
	.pgo_page_removed = erofs_ishare_page_removed,
	.pgo_can_alloc_page = erofs_ishare_can_alloc_page,
};

static int
erofs_ishare_type(void)
{
	int type;

	mtx_lock(&erofs_ishare_type_lock);
	if (erofs_ishare_pager_type < 0) {
		erofs_ishare_pager_type =
		    vm_pager_alloc_dyn_type(&erofs_ishare_pagerops, OBJT_SWAP);
		if (erofs_ishare_pager_type < 0)
			erofs_ishare_pager_type = -1;
	}
	type = erofs_ishare_pager_type;
	mtx_unlock(&erofs_ishare_type_lock);
	return (type);
}

void
erofs_ishare_sbi_init(struct erofs_sb_info *sbi)
{
	mtx_init(&sbi->ishare_lock, "erofs ishare sbi", NULL, MTX_DEF);
	sbi->ishare_refs = 1;
	sbi->ishare_unmounting = false;
}

static bool
erofs_ishare_sbi_hold(struct erofs_sb_info *sbi)
{
	bool held;

	mtx_lock(&sbi->ishare_lock);
	held = !sbi->ishare_unmounting;
	if (held)
		sbi->ishare_refs++;
	mtx_unlock(&sbi->ishare_lock);
	return (held);
}

void
erofs_ishare_sbi_release(struct erofs_sb_info *sbi)
{
	bool final;

	mtx_lock(&sbi->ishare_lock);
	KASSERT(sbi->ishare_refs != 0, ("erofs ishare sbi release underflow"));
	final = --sbi->ishare_refs == 0;
	mtx_unlock(&sbi->ishare_lock);
	if (final)
		(void)erofs_sb_free_deferred(sbi);
}

void
erofs_ishare_mount_detach(struct erofs_sb_info *sbi)
{
	bool final;

	mtx_lock(&sbi->ishare_lock);
	KASSERT(!sbi->ishare_unmounting, ("erofs ishare mount detached twice"));
	sbi->ishare_unmounting = true;
	/* No provider callback may use the mount after this point. */
	sbi->mnt = NULL;
	KASSERT(sbi->ishare_refs != 0,
	    ("erofs ishare mount reference missing"));
	final = --sbi->ishare_refs == 0;
	mtx_unlock(&sbi->ishare_lock);
	if (final)
		(void)erofs_sb_free_deferred(sbi);
}

static void
erofs_ishare_backend_free(struct erofs_ishare_backend *backend)
{
	struct erofs_sb_info *sbi;

	sbi = backend->sbi;
	erofs_xattr_cache_fini(sbi, &backend->inode);
	free(backend, M_EROFS);
	erofs_ishare_sbi_release(sbi);
}

static bool
erofs_ishare_key_equal(const struct erofs_ishare_entry *entry, const void *key,
    size_t key_len, uint64_t size)
{
	return (entry->size == size && entry->key_len == key_len &&
	    memcmp(entry->key, key, key_len) == 0);
}

static void
erofs_ishare_entry_free_unlinked(struct erofs_ishare_entry *entry)
{
	struct erofs_ishare_backend *backend;

	backend = entry->backend;
	free(entry->key, M_EROFS);
	free(entry, M_EROFS);
	erofs_ishare_backend_free(backend);
}

static int
erofs_ishare_fill_pages(struct erofs_ishare_entry *entry, vm_page_t *ma,
    int count, int *rbehind, int *rahead)
{
	struct erofs_ishare_backend *backend;
	void *data;
	erofs_off_t start, end;
	size_t len, copy_len, page_off;
	int error, i;

	if (rbehind != NULL)
		*rbehind = 0;
	if (rahead != NULL)
		*rahead = 0;
	if (count <= 0)
		return (VM_PAGER_OK);
	backend = entry->backend;
	start = IDX_TO_OFF(ma[0]->pindex);
	if (start >= backend->inode.size)
		return (VM_PAGER_BAD);
	end = IDX_TO_OFF(ma[count - 1]->pindex + 1);
	if (end < start || end > backend->inode.size)
		end = backend->inode.size;
	len = (size_t)(end - start);
	if (len == 0)
		return (VM_PAGER_BAD);

	error = erofs_read_data(backend->sbi, &backend->inode, start, len,
	    &data);
	if (error != 0)
		return (VM_PAGER_ERROR);
	for (i = 0; i < count; i++) {
		vm_page_t m;
		struct sf_buf *sf;
		char *dst;

		m = ma[i];
		if (m == bogus_page)
			continue;
		page_off = (size_t)(IDX_TO_OFF(m->pindex) - start);
		if (page_off >= len)
			copy_len = 0;
		else
			copy_len = MIN((size_t)PAGE_SIZE, len - page_off);
		sf = sf_buf_alloc(m, SFB_CATCH);
		if (sf == NULL) {
			free(data, M_EROFS);
			return (VM_PAGER_AGAIN);
		}
		dst = sf_buf_kva(sf);
		if (copy_len != 0)
			memcpy(dst, (char *)data + page_off, copy_len);
		if (copy_len < PAGE_SIZE)
			bzero(dst + copy_len, PAGE_SIZE - copy_len);
		sf_buf_free(sf);
		vm_page_valid(m);
	}
	free(data, M_EROFS);
	return (VM_PAGER_OK);
}

static int
erofs_ishare_getpages(vm_object_t object, vm_page_t *ma, int count,
    int *rbehind, int *rahead)
{
	struct erofs_ishare_entry *entry;

	entry = object->handle;
	if (entry == NULL || entry->backend == NULL)
		return (VM_PAGER_BAD);
	return (erofs_ishare_fill_pages(entry, ma, count, rbehind, rahead));
}

static int
erofs_ishare_getpages_async(vm_object_t object, vm_page_t *ma, int count,
    int *rbehind, int *rahead, pgo_getpages_iodone_t iodone, void *arg)
{
	int error, i;

	error = erofs_ishare_getpages(object, ma, count, rbehind, rahead);
	if (iodone != NULL) {
		/* The completion callback owns and releases the xbusy pages. */
		(*iodone)(arg, ma, count, error == VM_PAGER_OK ? 0 : EIO);
	} else {
		for (i = 0; i < count; i++) {
			if (ma[i] != bogus_page && vm_page_xbusied(ma[i]))
				vm_page_xunbusy_unchecked(ma[i]);
		}
	}
	return (error);
}

static vm_object_t
erofs_ishare_alloc(void *handle __unused, vm_ooffset_t size __unused,
    vm_prot_t prot __unused, vm_ooffset_t offset __unused,
    struct ucred *cred __unused)
{
	return (NULL);
}

static void
erofs_ishare_dealloc(vm_object_t object)
{
	struct erofs_ishare_entry *entry;
	struct erofs_ishare_backend *backend;

	VM_OBJECT_ASSERT_WLOCKED(object);
	mtx_lock(&erofs_ishare_type_lock);
	erofs_ishare_dealloc_count++;
	mtx_unlock(&erofs_ishare_type_lock);
	entry = object->handle;
	object->handle = NULL;
	object->type = OBJT_DEAD;
	vm_object_clear_flag(object, OBJ_SWAP);
	if (entry == NULL)
		goto out;
	mtx_lock(&erofs_ishare_registry_lock);
	if (entry->linked) {
		LIST_REMOVE(entry, link);
		entry->linked = false;
	}
	mtx_unlock(&erofs_ishare_registry_lock);
	backend = entry->backend;
	free(entry->key, M_EROFS);
	free(entry, M_EROFS);
	erofs_ishare_backend_free(backend);
out:
	mtx_lock(&erofs_ishare_type_lock);
	KASSERT(erofs_ishare_dealloc_count != 0,
	    ("erofs ishare dealloc reference underflow"));
	erofs_ishare_dealloc_count--;
	mtx_unlock(&erofs_ishare_type_lock);
}

static void
erofs_ishare_putpages(vm_object_t object __unused, vm_page_t *ma, int count,
    int flags __unused, int *rtvals)
{
	int i;

	for (i = 0; i < count; i++)
		rtvals[i] = ma[i]->dirty == 0 ? VM_PAGER_OK : VM_PAGER_AGAIN;
}

static boolean_t
erofs_ishare_haspage(vm_object_t object, vm_pindex_t pindex, int *before,
    int *after)
{
	struct erofs_ishare_entry *entry;
	vm_pindex_t npages, remain;

	entry = object->handle;
	if (before != NULL)
		*before = 0;
	if (after != NULL)
		*after = 0;
	if (entry == NULL)
		return (FALSE);
	npages = atop(round_page(entry->backend->inode.size));
	if (pindex >= npages)
		return (FALSE);
	remain = npages - pindex - 1;
	if (after != NULL)
		*after = MIN(remain, (vm_pindex_t)EROFS_ISHARE_READAHEAD);
	return (TRUE);
}

static int
erofs_ishare_populate(vm_object_t object __unused, vm_pindex_t pindex __unused,
    int fault_type __unused, vm_prot_t max_prot __unused,
    vm_pindex_t *first __unused, vm_pindex_t *last __unused)
{
	return (EOPNOTSUPP);
}

static void
erofs_ishare_pageunswapped(vm_page_t m __unused)
{
}

static void
erofs_ishare_update_writecount(vm_object_t object __unused,
    vm_offset_t start __unused, vm_offset_t end __unused)
{
}

static void
erofs_ishare_release_writecount(vm_object_t object __unused,
    vm_offset_t start __unused, vm_offset_t end __unused)
{
}

static void
erofs_ishare_set_writeable_dirty(vm_object_t object __unused)
{
}

static bool
erofs_ishare_mightbedirty(vm_object_t object __unused)
{
	return (false);
}

static void
erofs_ishare_getvp(vm_object_t object __unused, struct vnode **vpp,
    bool *vp_heldp)
{
	if (vpp != NULL)
		*vpp = NULL;
	if (vp_heldp != NULL)
		*vp_heldp = false;
}

static void
erofs_ishare_freespace(vm_object_t object __unused, vm_pindex_t start __unused,
    vm_size_t size __unused)
{
}

static void
erofs_ishare_page_inserted(vm_object_t object __unused, vm_page_t m __unused)
{
}

static void
erofs_ishare_page_removed(vm_object_t object __unused, vm_page_t m __unused)
{
}

static boolean_t
erofs_ishare_can_alloc_page(vm_object_t object __unused,
    vm_pindex_t pindex __unused)
{
	return (TRUE);
}

static int
erofs_ishare_make_key(struct erofs_sb_info *sbi, const void *fp, size_t fp_len,
    char **keyp, size_t *key_lenp)
{
	size_t key_len;
	char *key;

	if (fp_len > EROFS_ISHARE_MAX_FINGERPRINT)
		return (EINTEGRITY);
	if (sbi->domain_id_len > SIZE_MAX - fp_len - 1)
		return (EOVERFLOW);
	key_len = sbi->domain_id_len + 1 + fp_len;
	key = malloc(key_len, M_EROFS, M_WAITOK);
	memcpy(key, sbi->domain_id, sbi->domain_id_len);
	key[sbi->domain_id_len] = '\0';
	memcpy(key + sbi->domain_id_len + 1, fp, fp_len);
	*keyp = key;
	*key_lenp = key_len;
	return (0);
}

static struct erofs_ishare_backend *
erofs_ishare_backend_create(struct erofs_sb_info *sbi,
    const struct erofs_inode *vi)
{
	struct erofs_ishare_backend *backend;

	if (!erofs_ishare_sbi_hold(sbi))
		return (NULL);
	backend = malloc(sizeof(*backend), M_EROFS, M_WAITOK | M_ZERO);
	backend->sbi = sbi;
	bzero(&backend->inode, sizeof(backend->inode));
	/* z_ra_hint is concurrently updated; the cache hint is disposable. */
	memcpy(&backend->inode, vi, offsetof(struct erofs_inode, z_ra_hint));
	memcpy((char *)&backend->inode +
		offsetof(struct erofs_inode, z_initialized),
	    (const char *)vi + offsetof(struct erofs_inode, z_initialized),
	    offsetof(struct erofs_inode, xattr_cache) -
		offsetof(struct erofs_inode, z_initialized));
	erofs_xattr_cache_init(&backend->inode);
	return (backend);
}

static struct erofs_ishare_entry *
erofs_ishare_entry_create(struct erofs_ishare_backend *backend, char *key,
    size_t key_len, uint64_t size, int pagertype)
{
	struct erofs_ishare_entry *entry;

	entry = malloc(sizeof(*entry), M_EROFS, M_WAITOK | M_ZERO);
	entry->key = key;
	entry->key_len = key_len;
	entry->size = size;
	entry->backend = backend;
	entry->object = vm_object_allocate_dyn(pagertype,
	    atop(round_page(size)), OBJ_SWAP);
	entry->object->handle = entry;
	entry->linked = false;
	return (entry);
}

static int
erofs_ishare_attach_impl(struct vnode *vp, bool *attachedp)
{
	struct erofs_ishare_backend *backend;
	struct erofs_ishare_entry *entry, *found;
	struct erofs_inode *vi;
	struct erofs_sb_info *sbi;
	vm_object_t object, old;
	void *fingerprint;
	char *key;
	size_t fp_len, key_len;
	int error, pagertype;

	*attachedp = false;
	sbi = MTOE(vp->v_mount);
	if (sbi == NULL || !test_opt(&sbi->opt, INODE_SHARE) ||
	    vp->v_type != VREG)
		return (0);
	vi = VTOE(vp);
	fingerprint = NULL;
	fp_len = 0;
	error = erofs_get_ishare_fingerprint(vp, &fingerprint, &fp_len);
	if (error == ENOATTR)
		return (0); /* Per-inode fallback is intentional. */
	if (error != 0)
		return (error);
	if (fp_len > EROFS_ISHARE_MAX_FINGERPRINT) {
		free(fingerprint, M_EROFS);
		return (EINTEGRITY);
	}
	error = erofs_ishare_make_key(sbi, fingerprint, fp_len, &key, &key_len);
	free(fingerprint, M_EROFS);
	if (error != 0)
		return (error);
	pagertype = erofs_ishare_type();
	if (pagertype < 0) {
		free(key, M_EROFS);
		return (ENOMEM);
	}
	old = atomic_load_ptr(&vp->v_object);

	mtx_lock(&erofs_ishare_registry_lock);
	LIST_FOREACH(found, &erofs_ishare_entries, link) {
		if (erofs_ishare_key_equal(found, key, key_len, vi->size) &&
		    refcount_acquire_if_not_zero(&found->object->ref_count)) {
			object = found->object;
			mtx_unlock(&erofs_ishare_registry_lock);
			free(key, M_EROFS);
			goto attach;
		}
	}
	mtx_unlock(&erofs_ishare_registry_lock);

	if (erofs_inode_is_data_compressed(vi->datalayout) &&
	    !vi->z_initialized) {
		error = z_erofs_fill_inode(sbi, vi);
		if (error != 0) {
			free(key, M_EROFS);
			return (error);
		}
	}
	backend = erofs_ishare_backend_create(sbi, vi);
	if (backend == NULL) {
		free(key, M_EROFS);
		return (EBUSY);
	}
	entry = erofs_ishare_entry_create(backend, key, key_len, vi->size,
	    pagertype);
	mtx_lock(&erofs_ishare_registry_lock);
	LIST_FOREACH(found, &erofs_ishare_entries, link) {
		if (erofs_ishare_key_equal(found, key, key_len, vi->size) &&
		    refcount_acquire_if_not_zero(&found->object->ref_count)) {
			object = found->object;
			mtx_unlock(&erofs_ishare_registry_lock);
			vm_object_deallocate(entry->object);
			goto attach;
		}
	}
	entry->linked = true;
	LIST_INSERT_HEAD(&erofs_ishare_entries, entry, link);
	object =
	    entry->object; /* Transfer the initial object reference to vp. */
	mtx_unlock(&erofs_ishare_registry_lock);

attach:
	if (old != NULL && old->type == pagertype) {
		/* The vnode already owns the object reference. */
		vm_object_deallocate(object);
		*attachedp = true;
		return (0);
	}
	if (old != NULL && old->type == OBJT_VNODE && old->handle == vp)
		vnode_destroy_vobject(vp);
	else if (old != NULL) {
		VI_LOCK(vp);
		if (vp->v_object == old)
			vp->v_object = NULL;
		VI_UNLOCK(vp);
		vm_object_deallocate(old);
	}
	VI_LOCK(vp);
	vp->v_object = object;
	VI_UNLOCK(vp);
	*attachedp = true;
	return (0);
}

static int
erofs_ishare_attach_enter(void)
{
	mtx_lock(&erofs_ishare_type_lock);
	while (erofs_ishare_module_unloading)
		(void)mtx_sleep(&erofs_ishare_module_unloading,
		    &erofs_ishare_type_lock, PUSER, "erofsi", 0);
	erofs_ishare_attach_count++;
	mtx_unlock(&erofs_ishare_type_lock);
	return (0);
}

static void
erofs_ishare_attach_leave(void)
{
	mtx_lock(&erofs_ishare_type_lock);
	KASSERT(erofs_ishare_attach_count != 0,
	    ("erofs ishare attach reference underflow"));
	erofs_ishare_attach_count--;
	mtx_unlock(&erofs_ishare_type_lock);
}

int
erofs_ishare_attach(struct vnode *vp, bool *attachedp)
{
	int error;

	(void)erofs_ishare_attach_enter();
	error = erofs_ishare_attach_impl(vp, attachedp);
	erofs_ishare_attach_leave();
	return (error);
}

int
erofs_ishare_module_unload_prepare(void)
{
	bool empty;

	mtx_lock(&erofs_ishare_type_lock);
	if (erofs_ishare_module_unloading || erofs_ishare_attach_count != 0 ||
	    erofs_ishare_dealloc_count != 0) {
		mtx_unlock(&erofs_ishare_type_lock);
		return (EBUSY);
	}
	/* Serialize the empty check against callbacks entering pgo_dealloc. */
	mtx_lock(&erofs_ishare_registry_lock);
	empty = LIST_EMPTY(&erofs_ishare_entries);
	if (empty)
		erofs_ishare_module_unloading = true;
	mtx_unlock(&erofs_ishare_registry_lock);
	mtx_unlock(&erofs_ishare_type_lock);
	return (empty ? 0 : EBUSY);
}

void
erofs_ishare_module_unload_abort(void)
{
	mtx_lock(&erofs_ishare_type_lock);
	KASSERT(erofs_ishare_module_unloading,
	    ("erofs ishare module unload was not prepared"));
	erofs_ishare_module_unloading = false;
	wakeup(&erofs_ishare_module_unloading);
	mtx_unlock(&erofs_ishare_type_lock);
}

void
erofs_ishare_module_unload_commit(void)
{
	mtx_lock(&erofs_ishare_type_lock);
	KASSERT(erofs_ishare_module_unloading,
	    ("erofs ishare module unload was not prepared"));
	KASSERT(erofs_ishare_attach_count == 0 &&
		erofs_ishare_dealloc_count == 0,
	    ("erofs ishare module unload with active callback"));
	if (erofs_ishare_pager_type >= 0) {
		vm_pager_free_dyn_type(erofs_ishare_pager_type);
		erofs_ishare_pager_type = -1;
	}
	erofs_ishare_module_unloading = false;
	wakeup(&erofs_ishare_module_unloading);
	mtx_unlock(&erofs_ishare_type_lock);
}

void
erofs_ishare_detach(struct vnode *vp)
{
	vm_object_t object;
	int type;

	mtx_lock(&erofs_ishare_type_lock);
	type = erofs_ishare_pager_type;
	mtx_unlock(&erofs_ishare_type_lock);
	if (type < 0)
		return;
	VI_LOCK(vp);
	object = vp->v_object;
	if (object == NULL || object->type != type) {
		VI_UNLOCK(vp);
		return;
	}
	vp->v_object = NULL;
	/*
	 * Unlike a vnode pager, this shared object cannot receive the
	 * remaining text-unset callbacks after its vnode is reclaimed.
	 */
	if (vp->v_writecount < 0)
		vp->v_writecount = 0;
	VI_UNLOCK(vp);
	vm_object_deallocate(object);
}

int
erofs_ishare_read(struct vnode *vp, struct uio *uio, int ioflag)
{
	struct erofs_ishare_entry *entry;
	struct erofs_ishare_backend *backend;
	vm_object_t object;
	vm_page_t m;
	struct sf_buf *sf;
	off_t offset;
	size_t off, len;
	int error, rv;

	if (uio->uio_rw != UIO_READ || (ioflag & IO_DIRECT) != 0 ||
	    uio->uio_offset < 0)
		return (EJUSTRETURN);
	object = atomic_load_ptr(&vp->v_object);
	if (object == NULL)
		return (EJUSTRETURN);
	/* The object type and entry are stable only after acquiring the PIP. */
	vm_object_pip_add(object, 1);
	if ((object->flags & OBJ_DEAD) != 0) {
		error = EJUSTRETURN;
		goto out;
	}
	mtx_lock(&erofs_ishare_type_lock);
	if (object->type != erofs_ishare_pager_type) {
		mtx_unlock(&erofs_ishare_type_lock);
		error = EJUSTRETURN;
		goto out;
	}
	mtx_unlock(&erofs_ishare_type_lock);
	entry = object->handle;
	if (entry == NULL || entry->backend == NULL) {
		error = EIO;
		goto out;
	}
	backend = entry->backend;
	error = 0;
	while (uio->uio_resid > 0 &&
	    (uint64_t)uio->uio_offset < backend->inode.size) {
		offset = uio->uio_offset;
		off = (size_t)offset & PAGE_MASK;
		len = MIN((size_t)PAGE_SIZE - off, (size_t)uio->uio_resid);
		len = MIN(len,
		    (size_t)(backend->inode.size - (uint64_t)offset));
		VM_OBJECT_WLOCK(object);
		rv = vm_page_grab_valid(&m, object, OFF_TO_IDX(offset),
		    VM_ALLOC_NORMAL | VM_ALLOC_SBUSY | VM_ALLOC_IGN_SBUSY |
			VM_ALLOC_COUNT(EROFS_ISHARE_READAHEAD));
		VM_OBJECT_WUNLOCK(object);
		if (rv != VM_PAGER_OK) {
			error = EIO;
			break;
		}
		if (VN_IS_DOOMED(vp)) {
			vm_page_activate(m);
			vm_page_sunbusy(m);
			error = EJUSTRETURN;
			break;
		}
		sf = sf_buf_alloc(m, SFB_CATCH);
		if (sf == NULL) {
			vm_page_activate(m);
			vm_page_sunbusy(m);
			error = ENOMEM;
			break;
		}
		error = uiomove((char *)sf_buf_kva(sf) + off, len, uio);
		sf_buf_free(sf);
		if (error == 0)
			vm_page_reference(m);
		/* vm_page_grab_valid may have allocated an unqueued page. */
		vm_page_activate(m);
		vm_page_sunbusy(m);
		if (error != 0)
			break;
	}
out:
	vm_object_pip_wakeup(object);
	return (error);
}
