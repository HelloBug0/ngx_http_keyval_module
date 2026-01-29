
/*
 * Copyright (C) HelloBug0
 */


#include "ngx_http_keyval_module.h"

#include <nginx.h>
#include <ngx_config.h>

typedef struct {
    u_char                      color;
    u_char                      dummy;
    u_short                     key_len;
    uint32_t                    val_len;
    uint64_t                    expires;
    ngx_queue_t                 queue;
    u_char                      data[1];
} ngx_http_keyval_node_t;

typedef struct {
    ngx_rbtree_t                rbtree;
    ngx_rbtree_node_t           sentinel;
    ngx_queue_t                 lru_queue;
} ngx_http_keyval_shctx_t;

typedef struct {
    ngx_http_keyval_shctx_t    *sh;
    ngx_slab_pool_t            *shpool;
    ngx_str_t                   filename;
    time_t                      timeout;
    ngx_uint_t                  type;
    ngx_flag_t                  sync;
} ngx_http_keyval_ctx_t;

typedef struct {
    ngx_http_complex_value_t     key;
    ngx_str_t                    val;
    ngx_shm_zone_t              *shm_zone;
} ngx_http_keyval_keyval_t;

typedef struct {
    ngx_http_keyval_keyval_t     keyval;
} ngx_http_keyval_main_conf_t;


static void *ngx_http_keyval_create_main_conf(ngx_conf_t *cf);
static ngx_int_t ngx_http_keyval_get(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data);
static char *ngx_http_keyval_zone(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_keyval(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static void ngx_http_keyval_rbtree_insert_value(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel);
static void ngx_http_keyval_expire(ngx_http_keyval_ctx_t *ctx);
static ngx_int_t ngx_http_keyval_init_zone(ngx_shm_zone_t *shm_zone, void *data);
static ngx_int_t ngx_http_keyval_load_state_file(ngx_http_keyval_ctx_t *ctx, ngx_shm_zone_t *shm_zone);


static ngx_command_t  ngx_http_keyval_commands[] = {

    { ngx_string("keyval_zone"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_1MORE,
      ngx_http_keyval_zone,
      0,
      0,
      NULL },

    { ngx_string("keyval"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE3,
      ngx_http_keyval,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_keyval_main_conf_t, keyval),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_keyval_module_ctx = {
    NULL,                                  /* preconfiguration */
    NULL,                                  /* postconfiguration */

    ngx_http_keyval_create_main_conf,      /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


ngx_module_t  ngx_http_keyval_module = {
    NGX_MODULE_V1,
    &ngx_http_keyval_module_ctx,           /* module context */
    ngx_http_keyval_commands,              /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static void
ngx_http_keyval_rbtree_insert_value(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel)
{
    ngx_rbtree_node_t          **p;
    ngx_http_keyval_node_t      *lrn, *lrnt;

    for ( ;; ) {

        if (node->key < temp->key) {

            p = &temp->left;

        } else if (node->key > temp->key) {

            p = &temp->right;

        } else { /* node->key == temp->key */

            lrn = (ngx_http_keyval_node_t *) &node->color;
            lrnt = (ngx_http_keyval_node_t *) &temp->color;

            p = (ngx_memn2cmp(lrn->data, lrnt->data, lrn->key_len, lrnt->key_len) < 0)
                ? &temp->left : &temp->right;
        }

        if (*p == sentinel) {
            break;
        }

        temp = *p;
    }

    *p = node;
    node->parent = temp;
    node->left = sentinel;
    node->right = sentinel;
    ngx_rbt_red(node);
}


static char *
ngx_http_keyval_zone(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    u_char                            *p;
    size_t                             len;
    ssize_t                            size;
    ngx_str_t                         *value, name, s;
    time_t                             timeout;
    ngx_uint_t                         i;
    ngx_shm_zone_t                    *shm_zone;
    ngx_http_keyval_ctx_t             *ctx;

    value = cf->args->elts;

    ctx = ngx_pcalloc(cf->pool, sizeof(ngx_http_keyval_ctx_t));
    if (ctx == NULL) {
        return NGX_CONF_ERROR;
    }

    size = 0;
    name.len = 0;

    for (i = 1; i < cf->args->nelts; i++) {

        if (ngx_strncmp(value[i].data, "zone=", 5) == 0) {

            name.data = value[i].data + 5;

            p = (u_char *) ngx_strchr(name.data, ':');

            if (p == NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid zone size \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            name.len = p - name.data;

            s.data = p + 1;
            s.len = value[i].data + value[i].len - s.data;

            size = ngx_parse_size(&s);

            if (size == NGX_ERROR) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid zone size \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            if (size < (ssize_t) (8 * ngx_pagesize)) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "zone \"%V\" is too small", &value[i]);
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "state=", 6) == 0) {

            ctx->filename.data = value[i].data + 6;
            ctx->filename.len = value[i].len - 6;

            if (ctx->filename.len <= 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid state \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "timeout=", 8) == 0) {

            s.data = value[i].data + 8;
            s.len = value[i].len - 8;
            timeout = ngx_parse_time(&s, 0);
            if (timeout <= 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid rate \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            ctx->timeout = timeout;
            continue;
        }

        if (ngx_strncmp(value[i].data, "type=", 5) == 0) {

            p = value[i].data + 5;
            len = value[i].len - 5;

            if (len <= 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid type \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            if (ngx_strncmp(p, "string", len) == 0) {
                ctx->type = 1;
                continue;
            }

            if (ngx_strncmp(p, "ip", len) == 0) {
                ctx->type = 2;
                continue;
            }

            if (ngx_strncmp(p, "prefix", len) == 0) {
                ctx->type = 3;
                continue;
            }

            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid type \"%V\"", &value[i]);
            return NGX_CONF_ERROR;
        }

        if (ngx_strncmp(value[i].data, "sync", 4) == 0) {
            ctx->sync = 1;
            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[i]);
        return NGX_CONF_ERROR;
    }

    if (name.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" must have \"zone\" parameter",
                           &cmd->name);
        return NGX_CONF_ERROR;
    }

    shm_zone = ngx_shared_memory_add(cf, &name, size,
                                     &ngx_http_keyval_module);
    if (shm_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    if (shm_zone->data) {
        ctx = shm_zone->data;

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "%V \"%V\" is already bound",
                           &cmd->name, &name);
        return NGX_CONF_ERROR;
    }

    shm_zone->init = ngx_http_keyval_init_zone;
    shm_zone->data = ctx;

    return NGX_CONF_OK;
}


static void
ngx_http_keyval_expire(ngx_http_keyval_ctx_t *ctx)
{
    ngx_http_keyval_node_t  *kvn;
    ngx_queue_t             *q;
    ngx_time_t              *tp;
    uint64_t                 now;

    tp = ngx_timeofday();
    now = (uint64_t) tp->sec * 1000 + tp->msec;

    ngx_shmtx_lock(&ctx->shpool->mutex);

    for (q = ngx_queue_last(&ctx->sh->lru_queue);
         q != ngx_queue_sentinel(&ctx->sh->lru_queue);
         q = ngx_queue_prev(q))
    {
        kvn = ngx_queue_data(q, ngx_http_keyval_node_t, queue);

        if (kvn->expires && kvn->expires < now) {
            ngx_queue_remove(q);
            ngx_rbtree_delete(&ctx->sh->rbtree, (ngx_rbtree_node_t *) 
                ((char *) kvn - offsetof(ngx_rbtree_node_t, color)));
            ngx_slab_free_locked(ctx->shpool, kvn);
        }
    }

    ngx_shmtx_unlock(&ctx->shpool->mutex);
}


static ngx_int_t
ngx_http_keyval_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_http_keyval_ctx_t  *octx = data;
    ngx_http_keyval_ctx_t  *ctx = shm_zone->data;
    size_t                  len;
    
    if (octx) {
        ctx->sh = octx->sh;
        ctx->shpool = octx->shpool;
        return NGX_OK;
    }

    ctx->shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    if (shm_zone->shm.exists) {
        ctx->sh = ctx->shpool->data;
        ngx_http_keyval_expire(ctx);
        return NGX_OK;
    }

    ctx->sh = ngx_slab_calloc(ctx->shpool, sizeof(ngx_http_keyval_shctx_t));
    if (ctx->sh == NULL) {
        return NGX_ERROR;
    }

    ctx->shpool->data = ctx->sh;

    ngx_rbtree_init(&ctx->sh->rbtree, &ctx->sh->sentinel,
                    ngx_http_keyval_rbtree_insert_value);

    ngx_queue_init(&ctx->sh->lru_queue);

    len = sizeof(" in keyval zone \"\"") + shm_zone->shm.name.len;

    ctx->shpool->log_ctx = ngx_slab_calloc(ctx->shpool, len);
    if (ctx->shpool->log_ctx == NULL) {
        return NGX_ERROR;
    }

    ngx_sprintf(ctx->shpool->log_ctx, " in keyval zone \"%V\"%Z",
                &shm_zone->shm.name);

    ctx->shpool->log_nomem = 0;

    return ngx_http_keyval_load_state_file(ctx, shm_zone);
}


static ngx_int_t
ngx_http_keyval_load_state_file(ngx_http_keyval_ctx_t *ctx, ngx_shm_zone_t *shm_zone)
{
    ngx_fd_t                 fd;
    ngx_file_info_t          fi;
    u_char                  *buf;
    size_t                   len, size, key_len, val_len;
    cJSON                   *root, *item;
    ngx_rbtree_node_t       *node;
    ngx_http_keyval_node_t  *kvnode;
    u_char                  *p;
    uint32_t                 hash;
    ngx_time_t              *tp;
    uint64_t                 expires;

    if (ctx->filename.len == 0) {
        return NGX_OK;
    }

    fd = ngx_open_file(ctx->filename.data, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);
    if (fd == NGX_INVALID_FILE) {
        ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, ngx_errno,
                      "failed to open state file %V", &ctx->filename);
        return NGX_ERROR;
    }

    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, ngx_errno,
                      "failed to stat state file %V", &ctx->filename);
        ngx_close_file(fd);
        return NGX_ERROR;
    }

    len = ngx_file_size(&fi);
    buf = malloc(len + 1);
    if (buf == NULL) {
        ngx_close_file(fd);
        return NGX_ERROR;
    }

    if (ngx_read_fd(fd, buf, len) == NGX_ERROR) {
        ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, ngx_errno,
                      "failed to read state file %V", &ctx->filename);
        ngx_close_file(fd);
        free(buf);
        return NGX_ERROR;
    }

    ngx_close_file(fd);
    buf[len] = '\0';

    root = cJSON_Parse((char *)buf);
    free(buf);

    if (root == NULL) {
        ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                      "failed to parse JSON from state file %V", &ctx->filename);
        return NGX_ERROR;
    }

    if (!cJSON_IsObject(root)) {
        ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                      "invalid JSON format in state file %V", &ctx->filename);
        cJSON_Delete(root);
        return NGX_ERROR;
    }

    if (ctx->timeout == 0) {
        expires = 0;
    } else {
        tp = ngx_timeofday();
        expires = (uint64_t)tp->sec * 1000 + tp->msec + (uint64_t)ctx->timeout;
    }

    item = root->child;
    while (item) {
        if (!item->string || !item->valuestring) {
            item = item->next;
            continue;
        }

        key_len = ngx_strlen(item->string);
        hash = ngx_crc32_short((u_char *)item->string, key_len);

        val_len = ngx_strlen(item->valuestring);
        size = offsetof(ngx_rbtree_node_t, color)
               + offsetof(ngx_http_keyval_node_t, data)
               + key_len + val_len;

        node = ngx_slab_calloc(ctx->shpool, size);
        if (node == NULL) {
            ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                          "failed to allocate memory for key-value pair");
            cJSON_Delete(root);
            return NGX_ERROR;
        }

        node->key = hash;
        kvnode = (ngx_http_keyval_node_t *) &node->color;
        kvnode->key_len = (u_short)key_len;
        kvnode->val_len = (uint32_t)val_len;
        kvnode->expires = expires;

        p = kvnode->data;
        ngx_memcpy(p, item->string, key_len);
        p += key_len;
        ngx_memcpy(p, item->valuestring, val_len);

        ngx_rbtree_insert(&ctx->sh->rbtree, node);
        ngx_queue_insert_tail(&ctx->sh->lru_queue, &kvnode->queue);

        item = item->next;
    }

    cJSON_Delete(root);
    return NGX_OK;
}


static char *
ngx_http_keyval(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_keyval_main_conf_t       *kmcf = conf;
    ngx_shm_zone_t                    *shm_zone;
    ngx_http_compile_complex_value_t   ccv;
    ngx_http_variable_t               *var;
    ngx_str_t                          zone;
    ngx_str_t                         *value;

    value = cf->args->elts;

    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));

    ccv.cf = cf;
    ccv.value = &value[1];
    ccv.complex_value = &kmcf->keyval.key;

    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    if (value[2].data[0] == '$') {
        kmcf->keyval.val.len = value[2].len - 1;
        kmcf->keyval.val.data = value[2].data + 1;

        var = ngx_http_add_variable(cf, &kmcf->keyval.val, 0);
        if (var == NULL) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "invalid parameter \"%V\"", &value[3]);
            return NGX_CONF_ERROR;
        }

        var->get_handler = ngx_http_keyval_get;
    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "invalid parameter \"%V\"", &value[2]);
        return NGX_CONF_ERROR;
    }

    if (ngx_strncmp(value[3].data, "zone=", 5) == 0) {
        zone.len = value[3].len - 5;
        zone.data = value[3].data + 5;

        shm_zone = ngx_shared_memory_add(cf, &zone, 0,
                                         &ngx_http_keyval_module);
        if (shm_zone == NULL) {
            return NGX_CONF_ERROR;
        }

        kmcf->keyval.shm_zone = shm_zone;
    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "invalid parameter \"%V\"", &value[3]);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}

static ngx_int_t
ngx_http_keyval_get(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    ngx_int_t                   rc;
    ngx_http_keyval_ctx_t      *ctx;
    ngx_http_keyval_node_t     *kvnode;
    ngx_str_t                   key;
    uint32_t                    hash;
    ngx_rbtree_node_t          *node, *sentinel;
    ngx_http_keyval_main_conf_t *kmcf;
    ngx_shm_zone_t             *shm_zone;
    ngx_time_t                 *tp;
    uint64_t                    now;
    int64_t                     ms;

    kmcf = ngx_http_get_module_main_conf(r, ngx_http_keyval_module);

    if (ngx_http_complex_value(r, &kmcf->keyval.key, &key) != NGX_OK) {
        return NGX_ERROR;
    }

    hash = ngx_crc32_short(key.data, key.len);

    shm_zone = kmcf->keyval.shm_zone;
    ctx = shm_zone->data;

    ngx_shmtx_lock(&ctx->shpool->mutex);

    node = ctx->sh->rbtree.root;
    sentinel = ctx->sh->rbtree.sentinel;

    while (node != sentinel) {
        if (hash < node->key) {
            node = node->left;
            continue;
        }

        if (hash > node->key) {
            node = node->right;
            continue;
        }

        kvnode = (ngx_http_keyval_node_t *)&node->color;
        rc = ngx_memn2cmp(key.data, kvnode->data, key.len, (size_t) kvnode->key_len);
        if (rc == 0) {
            ngx_queue_remove(&kvnode->queue);
            ngx_queue_insert_head(&ctx->sh->lru_queue, &kvnode->queue);

            if (kvnode->expires != 0) {
                tp = ngx_timeofday();

                now = (uint64_t) tp->sec * 1000 + tp->msec;
                ms = kvnode->expires - now;

                if (ms < 0) {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                        "node already expired");
                    ngx_shmtx_unlock(&ctx->shpool->mutex);

                    v->not_found = 1;

                    return NGX_DONE;
                }
            }

            v->data = kvnode->data + key.len;
            v->len = kvnode->val_len;
            v->valid = 1;
            v->no_cacheable = 0;
            v->not_found = 0;

            ngx_shmtx_unlock(&ctx->shpool->mutex);
            return NGX_OK;
        }

        break;
    }

    ngx_shmtx_unlock(&ctx->shpool->mutex);

    v->not_found = 1;

    return NGX_OK;
}


static void *
ngx_http_keyval_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_keyval_main_conf_t    *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_keyval_main_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    return conf;
}

