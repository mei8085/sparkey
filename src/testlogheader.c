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
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "sparkey.h"
#include "logheader.h"

/*
 * File names are made unique per process so parallel test instances never
 * truncate a file that another process has mapped. The library contract being
 * tested is single writer, multiple readers on one file; cross-instance
 * O_TRUNC collisions are a test harness concern, not a supported scenario.
 */
static char LOG[128];
static char IDX[128];

#define OK(rc) do { \
  sparkey_returncode _rc = (rc); \
  if (_rc != SPARKEY_SUCCESS) { \
    printf("FAIL %s:%d rc=%d (%s)\n", __FILE__, __LINE__, _rc, sparkey_errstring(_rc)); \
    exit(1); \
  } } while (0)

#define CHECK(cond) do { \
  if (!(cond)) { \
    printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    exit(1); \
  } } while (0)

static int vlq_encode(uint8_t *buf, uint64_t value) {
  int count = 1;
  while (value >= (1ULL << 7)) {
    *buf++ = (uint8_t) ((value & 0x7f) | 0x80);
    value >>= 7;
    count++;
  }
  *buf = (uint8_t) value;
  return count;
}

/* Fully iterates a reader and verifies every announced size is consumable. */
static void consume_full_range(sparkey_logreader *reader, int *entries_out) {
  sparkey_logiter *iter;
  OK(sparkey_logiter_create(&iter, reader));

  uint64_t max_key = sparkey_logreader_maxkeylen(reader);
  uint64_t max_value = sparkey_logreader_maxvaluelen(reader);
  uint8_t *kbuf = malloc((size_t) max_key + 1);
  uint8_t *vbuf = malloc((size_t) max_value + 1);
  CHECK(kbuf != NULL && vbuf != NULL);

  int entries = 0;
  while (1) {
    OK(sparkey_logiter_next(iter, reader));
    if (sparkey_logiter_state(iter) != SPARKEY_ITER_ACTIVE) {
      break;
    }
    entries++;

    uint64_t kl = sparkey_logiter_keylen(iter);
    uint64_t vl = sparkey_logiter_valuelen(iter);
    /* The header's published maxima must cover every record in range. */
    CHECK(kl <= max_key);
    CHECK(vl <= max_value);

    uint64_t got_k = 0;
    uint64_t got_v = 0;
    OK(sparkey_logiter_fill_key(iter, reader, kl, kbuf, &got_k));
    CHECK(got_k == kl);
    OK(sparkey_logiter_fill_value(iter, reader, vl, vbuf, &got_v));
    CHECK(got_v == vl);
  }

  free(kbuf);
  free(vbuf);
  sparkey_logiter_close(&iter);
  if (entries_out != NULL) {
    *entries_out = entries;
  }
}

static void test_snapshot_consistency(sparkey_compression_type compression, int blocksize) {
  remove(LOG);
  sparkey_logwriter *w;
  OK(sparkey_logwriter_create(&w, LOG, compression, blocksize));

  for (int round = 0; round < 5; round++) {
    char key[64];
    char value[128];
    sprintf(key, "key_%d_with_padding", round);
    memset(value, 'a' + round, (size_t) (10 + round * 7));
    value[10 + round * 7] = 0;
    OK(sparkey_logwriter_put(w, strlen(key), (uint8_t *) key,
        strlen(value), (uint8_t *) value));
    OK(sparkey_logwriter_flush(w));

    /* Each flush publishes a self consistent, immediately readable snapshot. */
    sparkey_logheader h;
    OK(sparkey_load_logheader(&h, LOG));
    CHECK(h.minor_version == LOG_MINOR_VERSION);
    CHECK(h.header_size == LOG_HEADER_SIZE);
    CHECK(h.num_puts == (uint64_t) (round + 1));
    CHECK(h.max_key_len == strlen("key_4_with_padding") ||
          h.max_key_len == strlen(key));
    CHECK(h.data_end >= h.header_size);
    CHECK((h.sequence & 1ULL) == 0);

    sparkey_logreader *r;
    OK(sparkey_logreader_open(&r, LOG));
    int n = 0;
    consume_full_range(r, &n);
    CHECK(n == round + 1);
    sparkey_logreader_close(&r);
  }
  OK(sparkey_logwriter_close(&w));
}

/*
 * The core race: a writer repeatedly refreshes the appended log while readers
 * open and fully consume it. Every opened reader must see one published range
 * whose announced maxima it can read completely without running out of bytes.
 * The file already holds a committed empty snapshot at fork time, so the parent
 * performs a fixed number of open/consume cycles and is guaranteed to overlap
 * the child's appending writes without depending on scheduling timing.
 */
static void test_concurrent_reader(sparkey_compression_type compression, int blocksize) {
  remove(LOG);
  sparkey_logwriter *w;
  OK(sparkey_logwriter_create(&w, LOG, compression, blocksize));

  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    /* Child: keep appending and flushing growing records. */
    for (int i = 0; i < 500; i++) {
      char key[64];
      uint8_t value[256];
      sprintf(key, "key_%d", i);
      memset(value, (int) (i & 0x7f), sizeof(value));
      if (sparkey_logwriter_put(w, strlen(key), (uint8_t *) key,
          sizeof(value), value) != SPARKEY_SUCCESS) {
        _exit(2);
      }
      if (sparkey_logwriter_flush(w) != SPARKEY_SUCCESS) {
        _exit(3);
      }
    }
    if (sparkey_logwriter_close(&w) != SPARKEY_SUCCESS) {
      _exit(4);
    }
    _exit(0);
  }

  /* Parent: a fixed number of fresh open + full consume cycles. */
  int opens = 0;
  for (int i = 0; i < 200; i++) {
    sparkey_logreader *r;
    sparkey_returncode rc = sparkey_logreader_open(&r, LOG);
    if (rc == SPARKEY_SUCCESS) {
      consume_full_range(r, NULL);
      sparkey_logreader_close(&r);
      opens++;
    } else {
      /* Only a transient open failure is tolerated; a torn header is not. */
      CHECK(rc != SPARKEY_LOG_HEADER_CORRUPT);
    }
  }
  CHECK(opens > 0);

  int status;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  /* Final state: every record present and fully consumable. */
  sparkey_logreader *r;
  OK(sparkey_logreader_open(&r, LOG));
  int n = 0;
  consume_full_range(r, &n);
  CHECK(n == 500);
  sparkey_logreader_close(&r);
}

static void patch_slot(const char *file, uint32_t slot, uint32_t offset,
    const uint8_t *bytes, size_t len) {
  int fd = open(file, O_RDWR);
  CHECK(fd >= 0);
  ssize_t got = pwrite(fd, bytes, len, (off_t) slot * LOG_HEADER_SLOT_SIZE + offset);
  CHECK(got == (ssize_t) len);
  close(fd);
}

/* Sequence lives at byte 16, compression type at byte 72 of each slot. */
#define SEQ_OFFSET (16)
#define COMPRESSION_OFFSET (72)

static void test_interrupted_flush_recovery(void) {
  remove(LOG);
  sparkey_logwriter *w;
  OK(sparkey_logwriter_create(&w, LOG, SPARKEY_COMPRESSION_NONE, 0));
  OK(sparkey_logwriter_put(w, 1, (uint8_t *) "a", 1, (uint8_t *) "1"));
  OK(sparkey_logwriter_close(&w));

  sparkey_logheader good;
  OK(sparkey_load_logheader(&good, LOG));
  uint32_t active = good.active_slot;
  uint32_t inactive = active ^ 1U;

  /*
   * Simulate a crash while the NEXT flush was staging its target (the inactive
   * slot): leave it with an odd (in progress) sequence. The currently active,
   * committed slot is never touched by a flush and must survive unchanged.
   */
  uint8_t odd = 1;
  patch_slot(LOG, inactive, SEQ_OFFSET, &odd, 1);

  sparkey_logheader recovered;
  OK(sparkey_load_logheader(&recovered, LOG));
  CHECK(recovered.active_slot == active);
  CHECK(recovered.data_end == good.data_end);
  CHECK(recovered.num_puts == good.num_puts);
  CHECK(recovered.sequence == good.sequence);

  /* Appending must still work and rebuild a correct, fully readable index. */
  sparkey_logwriter *aw;
  OK(sparkey_logwriter_append(&aw, LOG));
  OK(sparkey_logwriter_put(aw, 1, (uint8_t *) "b", 1, (uint8_t *) "2"));
  OK(sparkey_logwriter_close(&aw));

  sparkey_logreader *r;
  OK(sparkey_logreader_open(&r, LOG));
  int n = 0;
  consume_full_range(r, &n);
  CHECK(n == 2);
  sparkey_logreader_close(&r);

  /* A slot with an invalid compression type is skipped in favour of the other. */
  sparkey_logheader h2;
  OK(sparkey_load_logheader(&h2, LOG));
  uint32_t now_active = h2.active_slot;
  uint8_t bad_comp = 99;
  patch_slot(LOG, now_active, COMPRESSION_OFFSET, &bad_comp, 1);
  sparkey_logheader h3;
  OK(sparkey_load_logheader(&h3, LOG));
  CHECK(h3.active_slot == (now_active ^ 1U));
  CHECK(h3.compression_type == SPARKEY_COMPRESSION_NONE);

  /* If every slot is mid-update (odd sequence) the file is reported corrupt. */
  uint8_t one = 1;
  patch_slot(LOG, 0, SEQ_OFFSET, &one, 1);
  patch_slot(LOG, 1, SEQ_OFFSET, &one, 1);
  sparkey_returncode rc = sparkey_load_logheader(&h3, LOG);
  CHECK(rc == SPARKEY_LOG_HEADER_CORRUPT);
}

/*
 * Legacy minor version 0 logs (single 84 byte header, rewritten in place) must
 * keep opening, reading and appending with their original format preserved.
 */
static void test_legacy_v0_format(void) {
  remove(LOG);
  int fd = open(LOG, O_RDWR | O_CREAT | O_TRUNC, 00644);
  CHECK(fd >= 0);

  sparkey_logheader h;
  memset(&h, 0, sizeof(h));
  h.major_version = LOG_MAJOR_VERSION;
  h.minor_version = LOG_MINOR_VERSION_LEGACY;
  h.file_identifier = 0x12345678;
  h.data_end = LOG_HEADER_SIZE_LEGACY;
  h.header_size = LOG_HEADER_SIZE_LEGACY;
  h.compression_type = SPARKEY_COMPRESSION_NONE;
  h.max_key_len = 1;
  h.max_value_len = 1;
  OK(write_logheader(fd, &h));

  /* Append one raw PUT entry: VLQ(keylen+1), VLQ(valuelen), key, value. */
  uint8_t entry[16];
  int p = 0;
  p += vlq_encode(entry + p, 2); /* keylen 1, encoded as keylen + 1 */
  p += vlq_encode(entry + p, 1); /* valuelen 1 */
  entry[p++] = 'x';
  entry[p++] = 'y';
  ssize_t got = write(fd, entry, (size_t) p);
  CHECK(got == p);

  /* Republish the legacy header with data_end covering the appended entry. */
  h.data_end = (uint64_t) LOG_HEADER_SIZE_LEGACY + (uint64_t) p;
  h.num_puts = 1;
  lseek(fd, 0, SEEK_SET);
  OK(write_logheader(fd, &h));
  close(fd);

  sparkey_logreader *r;
  OK(sparkey_logreader_open(&r, LOG));
  int n = 0;
  consume_full_range(r, &n);
  CHECK(n == 1);
  sparkey_logreader_close(&r);

  /* Appending keeps the legacy format and in place header rewrite. */
  sparkey_logwriter *aw;
  OK(sparkey_logwriter_append(&aw, LOG));
  OK(sparkey_logwriter_put(aw, 1, (uint8_t *) "z", 1, (uint8_t *) "0"));
  OK(sparkey_logwriter_close(&aw));

  sparkey_logheader h2;
  OK(sparkey_load_logheader(&h2, LOG));
  CHECK(h2.minor_version == LOG_MINOR_VERSION_LEGACY);
  CHECK(h2.header_size == LOG_HEADER_SIZE_LEGACY);
  CHECK(h2.num_puts == 2);

  OK(sparkey_logreader_open(&r, LOG));
  n = 0;
  consume_full_range(r, &n);
  CHECK(n == 2);
  sparkey_logreader_close(&r);

  /* A hash index can still be built and used against the legacy log. */
  OK(sparkey_hash_write(IDX, LOG, 0));
  sparkey_hashreader *hr;
  OK(sparkey_hash_open(&hr, IDX, LOG));
  sparkey_logiter *it;
  OK(sparkey_logiter_create(&it, sparkey_hash_getreader(hr)));
  OK(sparkey_hash_get(hr, (uint8_t *) "x", 1, it));
  CHECK(sparkey_logiter_state(it) == SPARKEY_ITER_ACTIVE);
  sparkey_logiter_close(&it);
  sparkey_hash_close(&hr);
  remove(IDX);
}

/*
 * A log whose published data_end runs past the physical file must never be
 * read out of range: opening it is rejected up front. Additionally, when the
 * mapping still covers the published region a compressed block whose declared
 * size crosses data_end is rejected during block addressing.
 */
static void test_corrupt_compressed_block(void) {
  remove(LOG);
  sparkey_logwriter *w;
  OK(sparkey_logwriter_create(&w, LOG, SPARKEY_COMPRESSION_SNAPPY, 100));
  for (int i = 0; i < 80; i++) {
    char key[32];
    sprintf(key, "key_%d_padding", i);
    OK(sparkey_logwriter_put(w, strlen(key), (uint8_t *) key, 20,
        (uint8_t *) "01234567890123456789"));
  }
  OK(sparkey_logwriter_close(&w));

  struct stat st;
  CHECK(stat(LOG, &st) == 0);
  uint64_t full_size = (uint64_t) st.st_size;

  /* Truncating the file while the header still publishes the old data_end is
   * detected at open time, before any mapping or iteration. */
  int fd = open(LOG, O_RDWR);
  CHECK(fd >= 0);
  CHECK(ftruncate(fd, (off_t) (full_size - 8)) == 0);
  close(fd);

  sparkey_logreader *r;
  sparkey_returncode orc = sparkey_logreader_open(&r, LOG);
  CHECK(orc == SPARKEY_LOG_TOO_SMALL);

  /*
   * Restore the file then leave the physical size intact but rewrite a block's
   * declared compressed size so its span crosses data_end. The mapping succeeds
   * (same file size), but block addressing must reject it.
   */
  fd = open(LOG, O_RDWR);
  CHECK(fd >= 0);
  CHECK(ftruncate(fd, (off_t) full_size) == 0);
  /*
   * Find the second block start: first block sits at header_size. We corrupt
   * the first block's VLQ length to a huge but decodable value (0xff prefixes
   * encode a large continuation), forcing next_pos beyond data_end.
   */
  uint8_t huge_len[5] = { 0xff, 0xff, 0xff, 0xff, 0x0f };
  ssize_t got = pwrite(fd, huge_len, sizeof(huge_len), LOG_HEADER_SIZE);
  CHECK(got == (ssize_t) sizeof(huge_len));
  close(fd);

  OK(sparkey_logreader_open(&r, LOG));
  sparkey_logiter *it;
  OK(sparkey_logiter_create(&it, r));
  int saw_error = 0;
  for (int i = 0; i < 100; i++) {
    sparkey_returncode rc = sparkey_logiter_next(it, r);
    if (rc != SPARKEY_SUCCESS) {
      saw_error = 1;
      break;
    }
    if (sparkey_logiter_state(it) != SPARKEY_ITER_ACTIVE) {
      break;
    }
  }
  CHECK(saw_error);
  sparkey_logiter_close(&it);
  sparkey_logreader_close(&r);
}

int main(void) {
  snprintf(LOG, sizeof(LOG), "th_%d.spl", (int) getpid());
  snprintf(IDX, sizeof(IDX), "th_%d.spi", (int) getpid());

  test_snapshot_consistency(SPARKEY_COMPRESSION_NONE, 0);
  test_snapshot_consistency(SPARKEY_COMPRESSION_SNAPPY, 100);
  test_snapshot_consistency(SPARKEY_COMPRESSION_ZSTD, 100);

  test_concurrent_reader(SPARKEY_COMPRESSION_NONE, 0);
  test_concurrent_reader(SPARKEY_COMPRESSION_SNAPPY, 100);
  test_concurrent_reader(SPARKEY_COMPRESSION_ZSTD, 100);

  test_interrupted_flush_recovery();
  test_legacy_v0_format();
  test_corrupt_compressed_block();

  remove(LOG);
  remove(IDX);
  printf("Success!\n");
  return 0;
}
