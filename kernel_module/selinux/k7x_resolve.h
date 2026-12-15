/* K7x F20: resolve unexported SELinux internals via kallsyms.
 * Signatures match this exact 4.14.186 tree. */
#ifndef K7X_SELINUX_RESOLVE_H
#define K7X_SELINUX_RESOLVE_H

#include "../infra/s15_addr.h"
#include "ss/avtab.h"
#include "ss/ebitmap.h"
#include "ss/hashtab.h"

static inline int k7x_avc_ss_reset(struct selinux_avc *avc, u32 seqno)
{
    typedef int (*fn_t)(struct selinux_avc *, u32);
    static fn_t fn;
    if (!fn) fn = (fn_t)s15_runtime_addr("avc_ss_reset");
    return fn ? fn(avc, seqno) : -ENOENT;
}
#define avc_ss_reset k7x_avc_ss_reset

static inline struct avtab_node *k7x_avtab_insert_nonunique(struct avtab *a,
                                                             struct avtab_key *k,
                                                             struct avtab_datum *d)
{
    typedef struct avtab_node *(*fn_t)(struct avtab *, struct avtab_key *,
                                       struct avtab_datum *);
    static fn_t fn;
    if (!fn) fn = (fn_t)s15_runtime_addr("avtab_insert_nonunique");
    return fn ? fn(a, k, d) : NULL;
}
#define avtab_insert_nonunique k7x_avtab_insert_nonunique

static inline struct avtab_node *k7x_avtab_search_node(struct avtab *a,
                                                       struct avtab_key *k)
{
    typedef struct avtab_node *(*fn_t)(struct avtab *, struct avtab_key *);
    static fn_t fn;
    if (!fn) fn = (fn_t)s15_runtime_addr("avtab_search_node");
    return fn ? fn(a, k) : NULL;
}
#define avtab_search_node k7x_avtab_search_node

static inline struct avtab_node *k7x_avtab_search_node_next(struct avtab_node *node,
                                                           int specified)
{
    typedef struct avtab_node *(*fn_t)(struct avtab_node *, int);
    static fn_t fn;
    if (!fn) fn = (fn_t)s15_runtime_addr("avtab_search_node_next");
    return fn ? fn(node, specified) : NULL;
}
#define avtab_search_node_next k7x_avtab_search_node_next

static inline int k7x_ebitmap_get_bit(struct ebitmap *e, unsigned long bit)
{
    typedef int (*fn_t)(struct ebitmap *, unsigned long);
    static fn_t fn;
    if (!fn) fn = (fn_t)s15_runtime_addr("ebitmap_get_bit");
    return fn ? fn(e, bit) : 0;
}
#define ebitmap_get_bit k7x_ebitmap_get_bit

static inline int k7x_ebitmap_set_bit(struct ebitmap *e, unsigned long bit, int value)
{
    typedef int (*fn_t)(struct ebitmap *, unsigned long, int);
    static fn_t fn;
    if (!fn) fn = (fn_t)s15_runtime_addr("ebitmap_set_bit");
    return fn ? fn(e, bit, value) : -ENOENT;
}
#define ebitmap_set_bit k7x_ebitmap_set_bit

static inline int k7x_hashtab_insert(struct hashtab *h, void *key, void *datum)
{
    typedef int (*fn_t)(struct hashtab *, void *, void *);
    static fn_t fn;
    if (!fn) fn = (fn_t)s15_runtime_addr("hashtab_insert");
    return fn ? fn(h, key, datum) : -ENOENT;
}
#define hashtab_insert k7x_hashtab_insert

static inline void *k7x_hashtab_search(struct hashtab *h, const void *key)
{
    typedef void *(*fn_t)(struct hashtab *, const void *);
    static fn_t fn;
    if (!fn) fn = (fn_t)s15_runtime_addr("hashtab_search");
    return fn ? fn(h, key) : NULL;
}
#define hashtab_search k7x_hashtab_search

static inline void k7x_selinux_status_update_policyload(struct selinux_state *s, u32 seqno)
{
    typedef void (*fn_t)(struct selinux_state *, u32);
    static fn_t fn;
    if (!fn) fn = (fn_t)s15_runtime_addr("selinux_status_update_policyload");
    if (fn) fn(s, seqno);
}
#define selinux_status_update_policyload k7x_selinux_status_update_policyload

static inline void k7x_selnl_notify_policyload(u32 seqno)
{
    typedef void (*fn_t)(u32);
    static fn_t fn;
    if (!fn) fn = (fn_t)s15_runtime_addr("selnl_notify_policyload");
    if (fn) fn(seqno);
}
#define selnl_notify_policyload k7x_selnl_notify_policyload

#endif
