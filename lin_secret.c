/*
 * Linux Secret Service backend for bloodring.
 *
 * Loads libsecret and GLib at runtime with dlopen so building bloodring needs no
 * libsecret development headers. It uses the same Secret Service attributes as Python
 * keyring's SecretService backend: "service" and "username" for lookup/delete, plus
 * "application" = "Python keyring library" when storing. Calling the v/binary
 * entry points with a NULL schema talks directly to the Secret Service provider over
 * the session D-Bus and preserves arbitrary secret bytes. There is no file fallback.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

typedef int gboolean;
typedef unsigned int guint;
typedef int gint;
typedef char gchar;
typedef unsigned long gsize;
typedef long gssize;
typedef void *gpointer;
typedef const void *gconstpointer;

typedef struct _GError {
    guint domain;
    gint code;
    gchar *message;
} GError;

typedef struct _GHashTable GHashTable;
typedef struct _SecretValue SecretValue;

typedef guint (*GHashFunc)(gconstpointer key);
typedef gboolean (*GEqualFunc)(gconstpointer a, gconstpointer b);
typedef GHashTable *(*GHashTableNewFn)(GHashFunc hash_func, GEqualFunc key_equal_func);
typedef void (*GHashTableInsertFn)(GHashTable *hash_table, gpointer key, gpointer value);
typedef void (*GHashTableUnrefFn)(GHashTable *hash_table);
typedef gboolean (*StrEqualFn)(gconstpointer a, gconstpointer b);
typedef void (*GErrorFreeFn)(GError *error);
typedef SecretValue *(*SecretValueNewFn)(const gchar *secret, gssize length, const gchar *content_type);
typedef const gchar *(*SecretValueGetFn)(SecretValue *value, gsize *length);
typedef void (*SecretValueUnrefFn)(SecretValue *value);
typedef gboolean (*StoreFn)(const void *schema, GHashTable *attributes, const gchar *collection,
                            const gchar *label, SecretValue *value, void *cancellable, GError **error);
typedef SecretValue *(*LookupFn)(const void *schema, GHashTable *attributes, void *cancellable,
                                 GError **error);
typedef gboolean (*ClearFn)(const void *schema, GHashTable *attributes, void *cancellable,
                            GError **error);

typedef struct {
    int available;
    void *glib_handle;
    void *secret_handle;
    guint (*str_hash)(gconstpointer);
    StrEqualFn str_equal;
    GHashTableNewFn hash_table_new;
    GHashTableInsertFn hash_table_insert;
    GHashTableUnrefFn hash_table_unref;
    GErrorFreeFn error_free;
    SecretValueNewFn value_new;
    SecretValueGetFn value_get;
    SecretValueUnrefFn value_unref;
    StoreFn store;
    LookupFn lookup;
    ClearFn clear;
} BrSecretApi;

static BrSecretApi br_api;
static pthread_once_t br_api_once = PTHREAD_ONCE_INIT;

static void *br_sym(void *handle, const char *name) {
    return dlsym(handle, name);
}

static void br_api_load(void) {
    memset(&br_api, 0, sizeof(br_api));
    br_api.glib_handle = dlopen("libglib-2.0.so.0", RTLD_NOW | RTLD_LOCAL);
    if (br_api.glib_handle == NULL) {
        return;
    }
    br_api.secret_handle = dlopen("libsecret-1.so.0", RTLD_NOW | RTLD_LOCAL);
    if (br_api.secret_handle == NULL) {
        return;
    }
    br_api.str_hash = (guint (*)(gconstpointer))br_sym(br_api.glib_handle, "g_str_hash");
    br_api.str_equal = (StrEqualFn)br_sym(br_api.glib_handle, "g_str_equal");
    br_api.hash_table_new = (GHashTableNewFn)br_sym(br_api.glib_handle, "g_hash_table_new");
    br_api.hash_table_insert = (GHashTableInsertFn)br_sym(br_api.glib_handle, "g_hash_table_insert");
    br_api.hash_table_unref = (GHashTableUnrefFn)br_sym(br_api.glib_handle, "g_hash_table_unref");
    br_api.error_free = (GErrorFreeFn)br_sym(br_api.glib_handle, "g_error_free");
    br_api.value_new = (SecretValueNewFn)br_sym(br_api.secret_handle, "secret_value_new");
    br_api.value_get = (SecretValueGetFn)br_sym(br_api.secret_handle, "secret_value_get");
    br_api.value_unref = (SecretValueUnrefFn)br_sym(br_api.secret_handle, "secret_value_unref");
    br_api.store = (StoreFn)br_sym(br_api.secret_handle, "secret_password_storev_binary_sync");
    br_api.lookup = (LookupFn)br_sym(br_api.secret_handle, "secret_password_lookupv_binary_sync");
    br_api.clear = (ClearFn)br_sym(br_api.secret_handle, "secret_password_clearv_sync");
    br_api.available = br_api.str_hash != NULL && br_api.str_equal != NULL
        && br_api.hash_table_new != NULL && br_api.hash_table_insert != NULL
        && br_api.hash_table_unref != NULL && br_api.error_free != NULL
        && br_api.value_new != NULL && br_api.value_get != NULL && br_api.value_unref != NULL
        && br_api.store != NULL && br_api.lookup != NULL && br_api.clear != NULL;
}

static int br_api_ready(void) {
    pthread_once(&br_api_once, br_api_load);
    return br_api.available;
}

static int br_key_to_c(const uint8_t *input, size_t len, char *out, size_t cap) {
    if (input == NULL || len == 0 || len >= cap || memchr(input, 0, len) != NULL) {
        return 0;
    }
    memcpy(out, input, len);
    out[len] = '\0';
    return 1;
}

static GHashTable *br_build_attributes(const char *service, const char *account, int include_app) {
    GHashTable *attrs = br_api.hash_table_new(br_api.str_hash, br_api.str_equal);
    if (attrs == NULL) {
        return NULL;
    }
    br_api.hash_table_insert(attrs, (gpointer)"service", (gpointer)service);
    br_api.hash_table_insert(attrs, (gpointer)"username", (gpointer)account);
    if (include_app) {
        br_api.hash_table_insert(attrs, (gpointer)"application", (gpointer)"Python keyring library");
    }
    return attrs;
}

static int64_t br_fail_with_error(GError *error, int64_t code) {
    if (error != NULL) {
        br_api.error_free(error);
    }
    return code;
}

int64_t bloodring_lin_secret_get(const uint8_t *service, size_t service_len,
                                 const uint8_t *account, size_t account_len,
                                 uint8_t *out, size_t out_cap) {
    if (out == NULL || !br_api_ready()) {
        return -3;
    }
    char service_c[257];
    char account_c[257];
    if (!br_key_to_c(service, service_len, service_c, sizeof(service_c))
        || !br_key_to_c(account, account_len, account_c, sizeof(account_c))) {
        return -3;
    }
    GHashTable *attrs = br_build_attributes(service_c, account_c, 0);
    if (attrs == NULL) {
        return -3;
    }
    GError *error = NULL;
    SecretValue *value = br_api.lookup(NULL, attrs, NULL, &error);
    br_api.hash_table_unref(attrs);
    if (error != NULL) {
        return br_fail_with_error(error, -5);
    }
    if (value == NULL) {
        return -1;
    }
    gsize len = 0;
    const gchar *data = br_api.value_get(value, &len);
    if (data == NULL && len > 0) {
        br_api.value_unref(value);
        return -5;
    }
    if (len > out_cap) {
        br_api.value_unref(value);
        return -4;
    }
    if (len > 0) {
        memcpy(out, data, (size_t)len);
    }
    int64_t result = (int64_t)len;
    br_api.value_unref(value);
    return result;
}

int32_t bloodring_lin_secret_set(const uint8_t *service, size_t service_len,
                                 const uint8_t *account, size_t account_len,
                                 const uint8_t *secret, size_t secret_len) {
    if (!br_api_ready()) {
        return -3;
    }
    char service_c[257];
    char account_c[257];
    if (!br_key_to_c(service, service_len, service_c, sizeof(service_c))
        || !br_key_to_c(account, account_len, account_c, sizeof(account_c))) {
        return -3;
    }
    if (secret == NULL || secret_len == 0 || secret_len > 65536) {
        return -4;
    }
    char label[600];
    int label_len = snprintf(label, sizeof(label), "Password for '%s' on '%s'", account_c, service_c);
    if (label_len <= 0 || (size_t)label_len >= sizeof(label)) {
        return -3;
    }
    GHashTable *attrs = br_build_attributes(service_c, account_c, 1);
    if (attrs == NULL) {
        return -3;
    }
    SecretValue *value = br_api.value_new((const gchar *)secret, (gssize)secret_len,
                                          "application/octet-stream");
    if (value == NULL) {
        br_api.hash_table_unref(attrs);
        return -4;
    }
    GError *error = NULL;
    gboolean ok = br_api.store(NULL, attrs, NULL, label, value, NULL, &error);
    br_api.value_unref(value);
    br_api.hash_table_unref(attrs);
    if (error != NULL) {
        br_fail_with_error(error, -5);
        return -5;
    }
    return ok ? 0 : -5;
}

int32_t bloodring_lin_secret_delete(const uint8_t *service, size_t service_len,
                                    const uint8_t *account, size_t account_len) {
    if (!br_api_ready()) {
        return -3;
    }
    char service_c[257];
    char account_c[257];
    if (!br_key_to_c(service, service_len, service_c, sizeof(service_c))
        || !br_key_to_c(account, account_len, account_c, sizeof(account_c))) {
        return -3;
    }
    GHashTable *attrs = br_build_attributes(service_c, account_c, 0);
    if (attrs == NULL) {
        return -3;
    }
    GError *error = NULL;
    gboolean removed = br_api.clear(NULL, attrs, NULL, &error);
    br_api.hash_table_unref(attrs);
    if (error != NULL) {
        br_fail_with_error(error, -5);
        return -5;
    }
    return removed ? 0 : -1;
}
