/*
 * Windows support for bloodring: Credential Manager and console I/O.
 *
 * Credential storage uses generic credentials with the same target-name layout as
 * Python keyring's WinVaultKeyring: the service name is the primary target, and a
 * collision is preserved under "<account>@<service>". Secrets are stored as raw bytes
 * so bloodring's byte-oriented vault round-trips arbitrary values; Windows caps a
 * generic credential blob at CRED_MAX_CREDENTIAL_BLOB_SIZE (2560 bytes).
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincred.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <wchar.h>

#ifndef CRED_MAX_CREDENTIAL_BLOB_SIZE
#define CRED_MAX_CREDENTIAL_BLOB_SIZE (5 * 512)
#endif
#ifndef CRED_MAX_USERNAME_LENGTH
#define CRED_MAX_USERNAME_LENGTH (256 + 1 + 256)
#endif

#define BR_OK 0
#define BR_ERR_NOT_FOUND (-1)
#define BR_ERR_ACCESS_DENIED (-2)
#define BR_ERR_INVALID_KEY (-3)
#define BR_ERR_INVALID_SECRET (-4)
#define BR_ERR_FAILED (-5)

#define BR_WIDE_KEY_CAP 1024
#define BR_WIDE_COMPOUND_CAP 2048
#define BR_USER_CAP (CRED_MAX_USERNAME_LENGTH + 1)

typedef struct {
    wchar_t user[BR_USER_CAP];
    uint8_t blob[CRED_MAX_CREDENTIAL_BLOB_SIZE];
    DWORD blob_size;
} BrCredential;

static int32_t br_map_win32(DWORD err) {
    if (err == ERROR_NOT_FOUND) {
        return BR_ERR_NOT_FOUND;
    }
    if (err == ERROR_ACCESS_DENIED) {
        return BR_ERR_ACCESS_DENIED;
    }
    return BR_ERR_FAILED;
}

static int br_utf8_to_wide(const uint8_t *input, size_t len, wchar_t *out, size_t cap, DWORD *units) {
    if (input == NULL || out == NULL || cap < 2 || len == 0 || len > 0x7FFFFFFF) {
        return 0;
    }
    if (memchr(input, 0, len) != NULL) {
        return 0;
    }
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)input, (int)len,
                                out, (int)(cap - 1));
    if (n <= 0) {
        return 0;
    }
    out[n] = L'\0';
    if (units != NULL) {
        *units = (DWORD)n;
    }
    return 1;
}

static int br_compound_target(wchar_t *out, size_t cap, const wchar_t *account, size_t account_units,
                              const wchar_t *service, size_t service_units) {
    size_t need = account_units + 1 + service_units + 1;
    if (need > cap) {
        return 0;
    }
    memcpy(out, account, account_units * sizeof(wchar_t));
    out[account_units] = L'@';
    memcpy(out + account_units + 1, service, service_units * sizeof(wchar_t));
    out[account_units + 1 + service_units] = L'\0';
    return 1;
}

/* Fills out with the primary target's stored credential if it exists.
 * Returns BR_OK with *found set, or a negative error. */
static int32_t br_read_cred(const wchar_t *target, BrCredential *out, int *found) {
    *found = 0;
    PCREDENTIALW cred = NULL;
    if (!CredReadW(target, CRED_TYPE_GENERIC, 0, &cred)) {
        DWORD err = GetLastError();
        if (err == ERROR_NOT_FOUND) {
            return BR_OK;
        }
        return br_map_win32(err);
    }
    *found = 1;
    DWORD size = cred->CredentialBlobSize;
    if (size > sizeof(out->blob)) {
        CredFree(cred);
        return BR_ERR_INVALID_SECRET;
    }
    out->blob_size = size;
    if (size > 0 && cred->CredentialBlob != NULL) {
        memcpy(out->blob, cred->CredentialBlob, size);
    }
    size_t at = 0;
    if (cred->UserName != NULL) {
        while (at + 1 < BR_USER_CAP && cred->UserName[at] != L'\0') {
            out->user[at] = cred->UserName[at];
            at++;
        }
    }
    out->user[at] = L'\0';
    CredFree(cred);
    return BR_OK;
}

static int32_t br_write_cred(const wchar_t *target, const wchar_t *user, const uint8_t *blob,
                             size_t blob_size) {
    if (blob == NULL || blob_size == 0 || blob_size > CRED_MAX_CREDENTIAL_BLOB_SIZE) {
        return BR_ERR_INVALID_SECRET;
    }
    CREDENTIALW cred;
    ZeroMemory(&cred, sizeof(cred));
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = (LPWSTR)target;
    cred.UserName = (LPWSTR)user;
    cred.Comment = (LPWSTR)L"Stored using bloodring";
    cred.CredentialBlobSize = (DWORD)blob_size;
    cred.CredentialBlob = (LPBYTE)blob;
    cred.Persist = CRED_PERSIST_ENTERPRISE;
    if (!CredWriteW(&cred, 0)) {
        return br_map_win32(GetLastError());
    }
    return BR_OK;
}

static int64_t br_copy_out(const BrCredential *cred, uint8_t *out, size_t out_cap) {
    if (cred->blob_size > out_cap) {
        return BR_ERR_INVALID_SECRET;
    }
    if (cred->blob_size > 0) {
        memcpy(out, cred->blob, cred->blob_size);
    }
    return (int64_t)cred->blob_size;
}

int64_t bloodring_win_cred_get(const uint8_t *service, size_t service_len,
                               const uint8_t *account, size_t account_len,
                               uint8_t *out, size_t out_cap) {
    wchar_t service_w[BR_WIDE_KEY_CAP];
    wchar_t account_w[BR_WIDE_KEY_CAP];
    DWORD service_units = 0;
    DWORD account_units = 0;
    if (out == NULL || !br_utf8_to_wide(service, service_len, service_w, BR_WIDE_KEY_CAP, &service_units)
        || !br_utf8_to_wide(account, account_len, account_w, BR_WIDE_KEY_CAP, &account_units)) {
        return BR_ERR_INVALID_KEY;
    }

    BrCredential cred;
    int found = 0;
    int32_t rc = br_read_cred(service_w, &cred, &found);
    if (rc != BR_OK) {
        return rc;
    }
    if (found && wcscmp(cred.user, account_w) == 0) {
        return br_copy_out(&cred, out, out_cap);
    }

    wchar_t compound[BR_WIDE_COMPOUND_CAP];
    if (!br_compound_target(compound, BR_WIDE_COMPOUND_CAP, account_w, account_units,
                            service_w, service_units)) {
        return BR_ERR_INVALID_KEY;
    }
    rc = br_read_cred(compound, &cred, &found);
    if (rc != BR_OK) {
        return rc;
    }
    if (found && wcscmp(cred.user, account_w) == 0) {
        return br_copy_out(&cred, out, out_cap);
    }
    return BR_ERR_NOT_FOUND;
}

int32_t bloodring_win_cred_set(const uint8_t *service, size_t service_len,
                               const uint8_t *account, size_t account_len,
                               const uint8_t *secret, size_t secret_len) {
    wchar_t service_w[BR_WIDE_KEY_CAP];
    wchar_t account_w[BR_WIDE_KEY_CAP];
    DWORD service_units = 0;
    DWORD account_units = 0;
    if (!br_utf8_to_wide(service, service_len, service_w, BR_WIDE_KEY_CAP, &service_units)
        || !br_utf8_to_wide(account, account_len, account_w, BR_WIDE_KEY_CAP, &account_units)) {
        return BR_ERR_INVALID_KEY;
    }
    if (secret == NULL || secret_len == 0 || secret_len > CRED_MAX_CREDENTIAL_BLOB_SIZE) {
        return BR_ERR_INVALID_SECRET;
    }

    BrCredential existing;
    int found = 0;
    int32_t rc = br_read_cred(service_w, &existing, &found);
    if (rc != BR_OK) {
        return rc;
    }
    if (found) {
        size_t existing_units = wcslen(existing.user);
        wchar_t compound[BR_WIDE_COMPOUND_CAP];
        if (!br_compound_target(compound, BR_WIDE_COMPOUND_CAP, existing.user, existing_units,
                                service_w, service_units)) {
            return BR_ERR_INVALID_KEY;
        }
        if (existing.blob_size == 0) {
            /* Nothing useful to preserve; leave the old slot to be overwritten below. */
        } else {
            rc = br_write_cred(compound, existing.user, existing.blob, existing.blob_size);
            if (rc != BR_OK) {
                return rc;
            }
        }
    }
    return br_write_cred(service_w, account_w, secret, secret_len);
}

int32_t bloodring_win_cred_delete(const uint8_t *service, size_t service_len,
                                  const uint8_t *account, size_t account_len) {
    wchar_t service_w[BR_WIDE_KEY_CAP];
    wchar_t account_w[BR_WIDE_KEY_CAP];
    DWORD service_units = 0;
    DWORD account_units = 0;
    if (!br_utf8_to_wide(service, service_len, service_w, BR_WIDE_KEY_CAP, &service_units)
        || !br_utf8_to_wide(account, account_len, account_w, BR_WIDE_KEY_CAP, &account_units)) {
        return BR_ERR_INVALID_KEY;
    }

    wchar_t compound[BR_WIDE_COMPOUND_CAP];
    if (!br_compound_target(compound, BR_WIDE_COMPOUND_CAP, account_w, account_units,
                            service_w, service_units)) {
        return BR_ERR_INVALID_KEY;
    }

    int deleted = 0;
    const wchar_t *targets[2] = { service_w, compound };
    for (int i = 0; i < 2; i++) {
        BrCredential existing;
        int found = 0;
        int32_t rc = br_read_cred(targets[i], &existing, &found);
        if (rc != BR_OK) {
            return rc;
        }
        if (found && wcscmp(existing.user, account_w) == 0) {
            if (!CredDeleteW(targets[i], CRED_TYPE_GENERIC, 0)) {
                DWORD err = GetLastError();
                if (err != ERROR_NOT_FOUND) {
                    return br_map_win32(err);
                }
            }
            deleted = 1;
        }
    }
    return deleted ? BR_OK : BR_ERR_NOT_FOUND;
}

/* Console helpers used by the secure prompt on Windows. Handles are pinned by the caller. */
int32_t bloodring_win_console_read(uint64_t handle, uint16_t *buf, size_t cap) {
    if (handle == 0 || handle == (uint64_t)(uintptr_t)INVALID_HANDLE_VALUE || buf == NULL
        || cap == 0 || cap > 0x7FFFFFFFu) {
        return -1;
    }
    DWORD got = 0;
    if (!ReadConsoleW((HANDLE)(uintptr_t)handle, (LPWSTR)buf, (DWORD)cap, &got, NULL)) {
        return -1;
    }
    if (got > (DWORD)INT32_MAX) {
        return -1;
    }
    return (int32_t)got;
}

int32_t bloodring_win_console_write(uint64_t handle, const uint16_t *buf, size_t len) {
    if (handle == 0 || handle == (uint64_t)(uintptr_t)INVALID_HANDLE_VALUE) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }
    if (buf == NULL) {
        return -1;
    }
    DWORD total = 0;
    while ((size_t)total < len) {
        size_t remaining = len - (size_t)total;
        DWORD chunk = (DWORD)(remaining > 32768 ? 32768 : remaining);
        DWORD wrote = 0;
        if (!WriteConsoleW((HANDLE)(uintptr_t)handle, (const WCHAR *)(buf + total), chunk, &wrote, NULL)) {
            return -1;
        }
        if (wrote == 0) {
            return -1;
        }
        total += wrote;
    }
    if (total > (DWORD)INT32_MAX) {
        return (int32_t)INT32_MAX;
    }
    return (int32_t)total;
}
