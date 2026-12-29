/* Storage Atlas V4: read-only, batched readdir/fstatat metadata reader.
 * ABI is deliberately small and portable between macOS and Linux.
 * No content reads, recursive calls, mount traversal, writes or allocations per entry.
 */
#define _DEFAULT_SOURCE 1
#define _DARWIN_C_SOURCE 1
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#ifndef SA_SOURCE_SHA
#define SA_SOURCE_SHA "unverified"
#endif
#define SA_ABI 1u
#define SA_NAME_CAP 1024u
#define SA_MAX_BATCH 128u

typedef struct {
    uint64_t dev, ino, nlink;
    int64_t size, blocks;
    uint32_t mode;
    int32_t error;
    uint32_t name_length;
    char name[SA_NAME_CAP];
} sa_record;

typedef struct {
    DIR *dir;
    int pending_error;
    int stat_entries;
    int ended;
} sa_dir;

uint32_t sa_abi(void) { return SA_ABI; }
const char *sa_source_hash(void) { return SA_SOURCE_SHA; }
size_t sa_record_size(void) { return sizeof(sa_record); }
size_t sa_name_offset(void) { return offsetof(sa_record, name); }

void *sa_open(const char *path, uint64_t dev, uint64_t ino, int stat_entries) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) < 0) {
        int e = errno; close(fd); errno = e; return NULL;
    }
    /* Reject directories replaced between parent stat and open, including mounts. */
    if ((uint64_t)st.st_dev != dev || (uint64_t)st.st_ino != ino || !S_ISDIR(st.st_mode)) {
        close(fd); errno = ESTALE; return NULL;
    }
    DIR *dir = fdopendir(fd);
    if (!dir) { int e = errno; close(fd); errno = e; return NULL; }
    sa_dir *h = calloc(1, sizeof(*h));
    if (!h) { int e = errno; closedir(dir); errno = e; return NULL; }
    h->dir = dir; h->stat_entries = stat_entries;
    return h;
}

/* Positive count, zero at EOF, -1 with errno for iterator-level errors.
 * Per-entry stat failure lives in record.error. No retry of a partially read batch.
 */
int sa_read(void *ptr, sa_record *out, uint32_t cap) {
    sa_dir *h = ptr;
    if (!h || !out || cap == 0 || cap > SA_MAX_BATCH) { errno = EINVAL; return -1; }
    if (h->pending_error) { errno = h->pending_error; h->pending_error = 0; h->ended = 1; return -1; }
    if (h->ended) return 0;
    uint32_t n = 0;
    while (n < cap) {
        errno = 0;
        struct dirent *ent = readdir(h->dir);
        if (!ent) {
            int e = errno;
            h->ended = 1;
            if (e) {
                if (!n) { errno = e; return -1; }
                h->pending_error = e;
            }
            break;
        }
        const char *name = ent->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) continue;
        size_t len = strlen(name);
        if (len >= SA_NAME_CAP) {
            if (!n) { h->ended = 1; errno = ENAMETOOLONG; return -1; }
            h->pending_error = ENAMETOOLONG; break;
        }
        sa_record *r = &out[n++];
        r->name_length = (uint32_t)len;
        memcpy(r->name, name, len + 1);
        r->error = 0;
        r->dev = r->ino = r->nlink = 0;
        r->size = r->blocks = 0; r->mode = 0;
        if (h->stat_entries) {
            struct stat st;
            if (fstatat(dirfd(h->dir), name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
                r->error = errno;
            } else {
                r->dev = (uint64_t)st.st_dev;
                r->ino = (uint64_t)st.st_ino;
                r->nlink = (uint64_t)st.st_nlink;
                r->size = (int64_t)st.st_size;
                r->blocks = (int64_t)st.st_blocks;
                r->mode = (uint32_t)st.st_mode;
            }
        }
    }
    return (int)n;
}
void sa_close(void *ptr) {
    sa_dir *h = ptr;
    if (h) { closedir(h->dir); free(h); }
}
