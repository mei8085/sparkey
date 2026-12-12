/*
* Copyright (c) 2012-2013 Spotify AB
*
* Licensed under the Apache License, Version 2.0 (the "License"); you may not
* use this file except in compliance with the License. You may obtain a copy of
* the License at
*
* http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
* WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
* License for the specific language governing permissions and limitations under
* the License.
*/
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "util.h"
#include "sparkey.h"
#include "logheader.h"
#include "endiantools.h"
#include "buf.h"
#include "sparkey-internal.h"

#define MAGIC_VALUE_LOGWRITER (0x2866211b)


static inline int write_vlq(uint8_t *buf, uint64_t value) {
  int count = 1;
  while (value >= 1 << 7) {
    *buf = (value & 0x7f) | 0x80;
    value >>= 7;
    count++;
    buf++;
  }
  *buf = value;
  return count;
}

static sparkey_returncode assert_writer_open(sparkey_logwriter *log) {
  if (log->open_status != MAGIC_VALUE_LOGWRITER) {
    return SPARKEY_LOG_CLOSED;
  }
  return SPARKEY_SUCCESS;
}

sparkey_returncode sparkey_logwriter_create(sparkey_logwriter **log_ref, const char *filename, sparkey_compression_type compression_type, int compression_block_size) {
  sparkey_returncode returncode;
  int fd = -1;
  sparkey_logwriter *l = calloc(1, sizeof(sparkey_logwriter));
  if (l == NULL) {
    TRY(SPARKEY_INTERNAL_ERROR, error);
  }
  if (sparkey_uses_compressor(compression_type)) {
    if (compression_block_size < 10) {
      TRY(SPARKEY_INVALID_COMPRESSION_BLOCK_SIZE, error);
    }
    l->max_compressed_size = sparkey_compressors[compression_type].max_compressed_size(compression_block_size);
    l->compressed = malloc(l->max_compressed_size);
    if (l->compressed == NULL) {
      TRY(SPARKEY_INTERNAL_ERROR, error);
    }
  } else {
    compression_block_size = 0;
    l->compressed = NULL;
  }

  // Try removing it first, to avoid overwriting existing files that readers may be using.
  if (remove(filename) < 0) {
    int e = errno;
    if (e != ENOENT) {
      TRY(sparkey_remove_returncode(e), error);
    }
  }

  fd = open(filename, O_WRONLY | O_TRUNC | O_CREAT, 00644);
  if (fd == -1) {
    TRY(sparkey_create_returncode(errno), error);
  }
  l->fd = fd;

  l->header.compression_block_size = compression_block_size;
  l->header.compression_type = compression_type;

  TRY(rand32(&(l->header.file_identifier)), error);
  l->header.data_end = LOG_HEADER_SIZE;
  l->header.major_version = LOG_MAJOR_VERSION;
  l->header.minor_version = LOG_MINOR_VERSION;
  l->header.put_size = 0;
  l->header.delete_size = 0;
  l->header.num_puts = 0;
  l->header.num_deletes = 0;
  l->header.max_entries_per_block = 0;
  l->header.max_key_len = 0;
  l->header.max_value_len = 0;

  TRY(write_logheader(fd, &l->header), error);
  off_t pos = lseek(fd, 0, SEEK_CUR);
  if (pos != LOG_HEADER_SIZE) {
    TRY(SPARKEY_INTERNAL_ERROR, error);
  }

  TRY(buf_init(&l->file_buf, 1024*1024), error);
  TRY(buf_init(&l->block_buf, compression_block_size), error);

  l->entry_count = 0;

  l->error = SPARKEY_SUCCESS;
  l->clean_stream_end = 0;
  l->file_buf_base = 0;
  l->disk_stream_end = 0;
  l->committed_header = l->header;

  l->open_status = MAGIC_VALUE_LOGWRITER;
  *log_ref = l;
  return SPARKEY_SUCCESS;
error:
  if (l != NULL) {
    buf_close(&l->file_buf);
    buf_close(&l->block_buf);
    free(l->compressed);
    free(l);
  }
  if (fd >= 0) {
    close(fd);
  }
  return returncode;
}

sparkey_returncode sparkey_logwriter_append(sparkey_logwriter **log_ref, const char *filename) {
  sparkey_returncode returncode;
  int fd = -1;
  sparkey_logwriter *log = calloc(1, sizeof(sparkey_logwriter));
  if (log == NULL) {
    TRY(SPARKEY_INTERNAL_ERROR, error);
  }
  TRY(sparkey_load_logheader(&log->header, filename), error);

  if (log->header.major_version != LOG_MAJOR_VERSION) {
    TRY(SPARKEY_WRONG_LOG_MAJOR_VERSION, error);
  }
  if (log->header.minor_version != LOG_MINOR_VERSION) {
    TRY(SPARKEY_UNSUPPORTED_LOG_MINOR_VERSION, error);
  }

  if (sparkey_uses_compressor(log->header.compression_type)) {
    if (log->header.compression_block_size < 10) {
      TRY(SPARKEY_INVALID_COMPRESSION_BLOCK_SIZE, error);
    }
    log->max_compressed_size = sparkey_compressors[log->header.compression_type].max_compressed_size(
      log->header.compression_block_size);
    log->compressed = malloc(log->max_compressed_size);
  } else {
    log->header.compression_block_size = 0;
    log->compressed = NULL;
  }

  fd = open(filename, O_WRONLY, 00644);
  if (fd == -1) {
    int e = errno;
    TRY(sparkey_create_returncode(e), error);
  }
  log->fd = fd;

  lseek(fd, log->header.data_end, SEEK_SET);

  TRY(buf_init(&log->file_buf, 1024*1024), error);
  TRY(buf_init(&log->block_buf, log->header.compression_block_size), error);

  log->entry_count = 0;

  log->error = SPARKEY_SUCCESS;
  /* The existing log already contains put_size + delete_size bytes of encoded
   * records in the logical stream. The new session continues after them. */
  log->clean_stream_end = log->header.put_size + log->header.delete_size;
  log->file_buf_base = log->header.data_end - LOG_HEADER_SIZE;
  log->disk_stream_end = log->header.data_end - LOG_HEADER_SIZE;
  log->committed_header = log->header;

  log->open_status = MAGIC_VALUE_LOGWRITER;
  *log_ref = log;
  return SPARKEY_SUCCESS;
error:
  if (log != NULL) {
    buf_close(&log->file_buf);
    buf_close(&log->block_buf);
    free(log->compressed);
    free(log);
  }
  if (fd >= 0) {
    close(fd);
  }
  return returncode;
}

static sparkey_returncode flush_compressed(sparkey_logwriter *log) {
  log->flushed = 1;
  if (log->entry_count > (int) log->header.max_entries_per_block) {
    log->header.max_entries_per_block = log->entry_count;
  }
  log->entry_count = 0;
  sparkey_buf *block_buf = &log->block_buf;
  uint8_t *compressed = log->compressed;
  uint32_t compressed_size = log->max_compressed_size;
  sparkey_buf *file_buf = &log->file_buf;
  int fd = log->fd;

  sparkey_returncode ret = sparkey_compressors[log->header.compression_type].compress(
    block_buf->start, buf_used(block_buf), compressed, &compressed_size);
  if (ret != SPARKEY_SUCCESS) {
    return ret;
  }

  uint8_t buf1[10];
  ptrdiff_t written1 = write_vlq(buf1, compressed_size);
  RETHROW(buf_add(file_buf, fd, buf1, written1));
  RETHROW(buf_add(file_buf, fd, compressed, compressed_size));
  block_buf->cur = block_buf->start;
  return SPARKEY_SUCCESS;
}


/*
 * Append raw encoded record bytes to the file buffer for an uncompressed log.
 *
 * The buffer is flushed in fixed-size chunks. A counted flush records how
 * many bytes of the current chunk actually reached the file when a write
 * fails (e.g. ENOSPC/EDQUOT mid-chunk). Those counters are what allow close
 * to splice the missing tail of the confirmed record prefix without ever
 * rewriting bytes that are already on disk.
 */
static sparkey_returncode raw_file_add(sparkey_logwriter *log, const uint8_t *data, ptrdiff_t len) {
  sparkey_buf *fb = &log->file_buf;
  while (len > 0) {
    uint64_t remaining = buf_remaining(fb);
    if ((uint64_t) len <= remaining) {
      memcpy(fb->cur, data, (size_t) len);
      fb->cur += len;
      return SPARKEY_SUCCESS;
    }

    if (remaining > 0) {
      memcpy(fb->cur, data, (size_t) remaining);
      fb->cur += remaining;
      data += remaining;
      len -= (ptrdiff_t) remaining;
    }

    uint64_t written = 0;
    sparkey_returncode rc = buf_flushfile_counted(fb, log->fd, &written);
    log->disk_stream_end += written;
    if (rc != SPARKEY_SUCCESS) {
      return rc;
    }
    /* The flush reset the buffer; its start now corresponds to the next
     * stream offset. */
    log->file_buf_base += written;
  }
  return SPARKEY_SUCCESS;
}

/* Flush the leftover file buffer at an explicit flush boundary. For
 * uncompressed logs the stream accounting is updated; for compressed logs the
 * buffer holds framed blocks and no raw-stream accounting is maintained. */
static sparkey_returncode flush_file_buf_tracked(sparkey_logwriter *log) {
  sparkey_buf *fb = &log->file_buf;
  if (buf_used(fb) == 0) {
    return SPARKEY_SUCCESS;
  }
  uint64_t written = 0;
  sparkey_returncode rc = buf_flushfile_counted(fb, log->fd, &written);
  if (log->header.compression_type == SPARKEY_COMPRESSION_NONE) {
    log->disk_stream_end += written;
    if (rc == SPARKEY_SUCCESS) {
      log->file_buf_base += written;
    }
  }
  return rc;
}

static sparkey_returncode flush_writer(sparkey_logwriter *log) {
  if (buf_used(&log->block_buf) > 0) {
    RETHROW(flush_compressed(log));
  }
  if (buf_used(&log->file_buf) > 0) {
    RETHROW(flush_file_buf_tracked(log));
  }
  off_t pos = lseek(log->fd, 0, SEEK_CUR);
  if (pos == (off_t) -1) {
    return SPARKEY_INTERNAL_ERROR;
  }
  log->header.data_end = (uint64_t) pos;
  if (lseek(log->fd, 0, SEEK_SET) == (off_t) -1) {
    return SPARKEY_INTERNAL_ERROR;
  }
  RETHROW(write_logheader(log->fd, &log->header));
  if (lseek(log->fd, pos, SEEK_SET) == (off_t) -1) {
    return SPARKEY_INTERNAL_ERROR;
  }

  /* This header is now the coherent, reader-visible publish boundary. */
  log->committed_header = log->header;

  /* Can't build fsync support on lenny */
  /* fsync(log->fd); */
  return SPARKEY_SUCCESS;
}

sparkey_returncode sparkey_logwriter_flush(sparkey_logwriter *log) {
  RETHROW(assert_writer_open(log));
  /* Once a write failed, the writer can no longer publish a consistent
   * stream: never retry buffered bytes at a shifted offset. */
  if (log->error != SPARKEY_SUCCESS) {
    return log->error;
  }
  sparkey_returncode rc = flush_writer(log);
  if (rc != SPARKEY_SUCCESS) {
    log->error = rc;
  }
  return rc;
}

/*
 * Best-effort recovery after a sticky write failure.
 *
 * For uncompressed logs the data section is a plain concatenation of encoded
 * records and the writer knows the exact length L of the prefix of records
 * whose put/delete calls succeeded. The file already contains a contiguous
 * prefix of the stream up to D (the kernel accepted D bytes, including a
 * possible partial chunk write). The missing bytes [D, L) are still intact
 * in file_buf at known offsets, so they are appended at the correct position
 * and the header is published with data_end = LOG_HEADER_SIZE + L. The failed
 * record's fragment (if any) stays beyond L and is trimmed.
 *
 * For compressed logs the data section is a sequence of length-prefixed
 * compressed frames; a torn frame cannot be spliced generically, so the file
 * is restored to the last header that was fully published and the unpublished
 * tail is truncated.
 *
 * Recovery never changes the sticky error reported by close/flush.
 */
static void restore_committed_boundary(sparkey_logwriter *l) {
  if (lseek(l->fd, 0, SEEK_SET) == (off_t) -1) {
    return;
  }
  (void) write_logheader(l->fd, &l->committed_header);
  if (l->committed_header.data_end >= LOG_HEADER_SIZE) {
    if (ftruncate(l->fd, (off_t) l->committed_header.data_end) != 0) {
      /* Best effort: the header boundary is already restored. */
    }
  }
}

static void recover_after_failure(sparkey_logwriter *l) {
  if (l->header.compression_type != SPARKEY_COMPRESSION_NONE) {
    restore_committed_boundary(l);
    return;
  }

  const uint64_t header_size = LOG_HEADER_SIZE;
  uint64_t L = l->clean_stream_end;
  uint64_t D = l->disk_stream_end;
  int prefix_complete = (D >= L);

  if (L > D) {
    uint64_t B = l->file_buf_base;
    /* D lies inside the current file_buf chunk; D-B bytes of that chunk were
     * already written. The confirmed prefix ends at L, i.e. buffer offset
     * L-B. Append the missing range [D-B, L-B) at the correct file offset. */
    if (D >= B && L >= B && (L - B) <= buf_used(&l->file_buf)) {
      uint64_t start = D - B;
      uint64_t end = L - B;
      if (end > start) {
        off_t target = (off_t) (header_size + D);
        if (lseek(l->fd, target, SEEK_SET) == target) {
          size_t n = (size_t) (end - start);
          sparkey_returncode rc = write_full(l->fd, l->file_buf.start + start, n);
          if (rc == SPARKEY_SUCCESS) {
            D = L;
            prefix_complete = 1;
          }
        }
      } else {
        prefix_complete = 1;
      }
    }
  }

  if (prefix_complete) {
    /* The confirmed record prefix is now contiguous on disk. Publish its
     * boundary in the header and trim anything beyond it: when a partial
     * write ran past L it may have appended a fragment of the failed record,
     * which must not be visible after reopen. */
    l->header.data_end = header_size + L;
    if (lseek(l->fd, 0, SEEK_SET) != (off_t) -1 &&
        write_logheader(l->fd, &l->header) == SPARKEY_SUCCESS) {
      off_t published_end = (off_t) (header_size + L);
      if (ftruncate(l->fd, published_end) != 0) {
        /* The header already states the exact boundary; a trailing fragment
         * would be ignored by bounded readers, so this is best effort. */
      }
      return;
    }
  }

  restore_committed_boundary(l);
}

sparkey_returncode sparkey_logwriter_close(sparkey_logwriter **log_ref) {
  if (log_ref == NULL || *log_ref == NULL) {
    return SPARKEY_SUCCESS;
  }
  sparkey_logwriter *l = *log_ref;
  if (l->open_status != MAGIC_VALUE_LOGWRITER) {
    *log_ref = NULL;
    return SPARKEY_SUCCESS;
  }

  /* Preserve the first failure: close must report whether the write stream
   * was complete, even if a later recovery attempt repaired the file. */
  sparkey_returncode close_rc = l->error;
  if (close_rc == SPARKEY_SUCCESS) {
    close_rc = sparkey_logwriter_flush(l);
    if (close_rc != SPARKEY_SUCCESS) {
      l->error = close_rc;
    }
  }

  if (l->error != SPARKEY_SUCCESS) {
    recover_after_failure(l);
  }

  int fd = l->fd;
  (void) close(fd);
  buf_close(&l->file_buf);
  buf_close(&l->block_buf);
  if (l->compressed != NULL) {
    free(l->compressed);
  }

  l->open_status = 0;
  free(l);
  *log_ref = NULL;
  return close_rc;
}

static sparkey_returncode compressed_add(sparkey_logwriter *log, const uint8_t *data, ptrdiff_t len) {
  sparkey_buf *block_buf = &log->block_buf;

  while (1) {
    ptrdiff_t remaining = buf_remaining(block_buf);
    if (remaining >= len) {
      memcpy(block_buf->cur, data, len);
      block_buf->cur += len;
      return SPARKEY_SUCCESS;
    } else {
      memcpy(block_buf->cur, data, remaining);
      block_buf->cur += remaining;
      data += remaining;
      len -= remaining;
      RETHROW(flush_compressed(log));
    }
  }
  return SPARKEY_SUCCESS;
}


static sparkey_returncode log_add(sparkey_logwriter *log, uint64_t num1, uint64_t num2, uint64_t len1, const uint8_t *data1, uint64_t len2, const uint8_t *data2, ptrdiff_t *datasize) {
  uint8_t buf1[10];
  uint8_t buf2[10];

  uint64_t written1 = write_vlq(buf1, num1);
  uint64_t written2 = write_vlq(buf2, num2);

  *datasize = written1 + written2 + len1 + len2;
  uint64_t remaining;
  if (sparkey_uses_compressor(log->header.compression_type)) {
    remaining = buf_remaining(&log->block_buf);
    // todo: make it smarter by checking if it's better to flush directly
    uint64_t fits_in_one = written1 + written2 + len1 + len2 <= buf_size(&log->block_buf);
    uint64_t doesnt_fit_this = written1 + written2 + len1 + len2 > buf_remaining(&log->block_buf);
    if ((remaining < written1 + written2) || (fits_in_one && doesnt_fit_this)) {
      RETHROW(flush_compressed(log));
    }
    log->entry_count++;
    log->flushed = 0;
    RETHROW(compressed_add(log, buf1, written1));
    RETHROW(compressed_add(log, buf2, written2));
    RETHROW(compressed_add(log, data1, len1));
    RETHROW(compressed_add(log, data2, len2));
    if (log->flushed && buf_used(&log->block_buf) > 0) {
      RETHROW(flush_compressed(log));
    }
  } else {
    RETHROW(raw_file_add(log, buf1, (ptrdiff_t) written1));
    RETHROW(raw_file_add(log, buf2, (ptrdiff_t) written2));
    RETHROW(raw_file_add(log, data1, (ptrdiff_t) len1));
    RETHROW(raw_file_add(log, data2, (ptrdiff_t) len2));
  }
  return SPARKEY_SUCCESS;
}

sparkey_returncode sparkey_logwriter_put(sparkey_logwriter *log, uint64_t keylen, const uint8_t *key, uint64_t valuelen, const uint8_t *value) {
  RETHROW(assert_writer_open(log));
  if (log->error != SPARKEY_SUCCESS) {
    return log->error;
  }
  ptrdiff_t datasize;
  sparkey_returncode rc = log_add(log, keylen + 1, valuelen, keylen, key, valuelen, value, &datasize);
  if (rc != SPARKEY_SUCCESS) {
    log->error = rc;
    return rc;
  }

  log->header.num_puts++;
  log->header.put_size += (uint64_t) datasize;
  log->clean_stream_end += (uint64_t) datasize;
  if (keylen > log->header.max_key_len) {
    log->header.max_key_len = keylen;
  }
  if (valuelen > log->header.max_value_len) {
    log->header.max_value_len = valuelen;
  }
  return SPARKEY_SUCCESS;
}

sparkey_returncode sparkey_logwriter_delete(sparkey_logwriter *log, uint64_t keylen, const uint8_t *key) {
  RETHROW(assert_writer_open(log));
  if (log->error != SPARKEY_SUCCESS) {
    return log->error;
  }
  ptrdiff_t datasize;
  sparkey_returncode rc = log_add(log, 0, keylen, 0, NULL, keylen, key, &datasize);
  if (rc != SPARKEY_SUCCESS) {
    log->error = rc;
    return rc;
  }

  log->header.num_deletes++;
  log->header.delete_size += (uint64_t) datasize;
  log->clean_stream_end += (uint64_t) datasize;
  return SPARKEY_SUCCESS;
}

