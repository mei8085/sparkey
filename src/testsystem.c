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
#include <inttypes.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <dirent.h>
#include <signal.h>
#include <time.h>

#include "sparkey.h"

static int max(int a, int b) {
  return a > b ? a : b;
}

static void _assert_equals(const char *file, int line, int expected, int actual) {
  if (expected != actual) {
    printf("%s:%d: Expected %d but got %d\n", file, line, expected, actual);
    exit(1);
  }
}

#define assert_equals(expected, actual) _assert_equals(__FILE__, __LINE__, expected, actual)

static void _assert_str_equals(const char *file, int line, const char *expected, const char *actual) {
  if (expected == NULL && actual != NULL) {
    printf("%s:%d: Expected NULL but got '%s'\n", file, line, actual);
    exit(1);
  }
  if (expected != NULL && actual == NULL) {
    printf("%s:%d: Expected '%s' but got NULL\n", file, line, expected);
    exit(1);
  }
  if (expected != NULL && actual != NULL && strcmp(expected, actual)) {
    printf("%s:%d: Expected '%s' but got '%s'\n", file, line, expected, actual);
    exit(1);
  }
}

#define assert_str_equals(expected, actual) _assert_str_equals(__FILE__, __LINE__, expected, actual)

void verify(sparkey_compression_type compression, int blocksize, int hashsize, int num_puts, int num_deletes, int num_puts2) {
  int expected_puts = max(0, num_puts - max(num_deletes, num_puts2));
  int expected_total = expected_puts + num_puts2;

  // write some data to the log
  sparkey_logwriter *mywriter;
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_create(&mywriter, "test.spl", compression, blocksize));

  for (int i = 0; i < num_puts; i++) {
    char key[100];
    char value[100];
    sprintf(key, "key_%d", i);
    sprintf(value, "value_%d", i);
    assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(mywriter, strlen(key), (uint8_t*) key, strlen(value), (uint8_t*) value));
  }

  for (int i = 0; i < num_deletes; i++) {
    char key[100];
    sprintf(key, "key_%d", i);
    assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_delete(mywriter, strlen(key), (uint8_t*) key));
  }

  for (int i = 0; i < num_puts2; i++) {
    char key[100];
    char value[100];
    sprintf(key, "key_%d", i);
    sprintf(value, "newvalue_%d", i);
    assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(mywriter, strlen(key), (uint8_t*) key, strlen(value), (uint8_t*) value));
  }

  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&mywriter));

  // verify correct log iteration
  sparkey_logreader *myreader;
  assert_equals(SPARKEY_SUCCESS, sparkey_logreader_open(&myreader, "test.spl"));
  sparkey_logiter *myiter;
  assert_equals(SPARKEY_SUCCESS, sparkey_logiter_create(&myiter, myreader));

  int visited = 0;
  while (1) {
    assert_equals(SPARKEY_SUCCESS, sparkey_logiter_next(myiter, myreader));
    if (sparkey_logiter_state(myiter) != SPARKEY_ITER_ACTIVE) {
      break;
    }
    visited++;
    uint64_t wanted_keylen = sparkey_logiter_keylen(myiter);

    // one extra byte to account for the extra \0 at the end, as we're going to compare it as a string.
    // By using calloc we also ensure that it initializes to 0 directly.
    uint8_t *keybuf = calloc(1 + wanted_keylen, 1);

    uint64_t actual_keylen;
    assert_equals(SPARKEY_SUCCESS, sparkey_logiter_fill_key(myiter, myreader, wanted_keylen, keybuf, &actual_keylen));
    assert_equals(wanted_keylen, actual_keylen);

    uint64_t wanted_valuelen = sparkey_logiter_valuelen(myiter);
    uint8_t *valuebuf = calloc(1 + wanted_valuelen, 1);
    uint64_t actual_valuelen;
    assert_equals(SPARKEY_SUCCESS, sparkey_logiter_fill_value(myiter, myreader, wanted_valuelen, valuebuf, &actual_valuelen));
    assert_equals(wanted_valuelen, actual_valuelen);

    sparkey_entry_type expected_type;
    int expected_id;
    const char *expected_value_prefix;
    if (visited <= num_puts) {
      expected_type = SPARKEY_ENTRY_PUT;
      expected_id = visited - 1;
      expected_value_prefix = "value";
    } else if (visited <= num_puts + num_deletes) {
      expected_type = SPARKEY_ENTRY_DELETE;
      expected_id = visited - num_puts - 1;
      expected_value_prefix = "UNUSED";
    } else {
      expected_type = SPARKEY_ENTRY_PUT;
      expected_id = visited - num_puts - num_deletes - 1;
      expected_value_prefix = "newvalue";
    }
    assert_equals(expected_type, sparkey_logiter_type(myiter));
    char expected_key[100];
    char expected_value[100];
    sprintf(expected_key, "key_%d", expected_id);
    sprintf(expected_value, "%s_%d", expected_value_prefix, expected_id);

    assert_str_equals(expected_key, (char*) keybuf);
    if (expected_type == SPARKEY_ENTRY_PUT) {
      assert_str_equals(expected_value, (char*) valuebuf);
    }

    free(keybuf);
    free(valuebuf);
  }
  assert_equals(num_puts + num_deletes + num_puts2, visited);
  sparkey_logreader_close(&myreader);
  sparkey_logiter_close(&myiter);

  // create the hash
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("test.spi", "test.spl", hashsize));

  // verify hash iteration
  sparkey_hashreader *myhashreader;
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_open(&myhashreader, "test.spi", "test.spl"));
  myreader = sparkey_hash_getreader(myhashreader);
  assert_equals(SPARKEY_SUCCESS, sparkey_logiter_create(&myiter, myreader));

  visited = 0;
  while (1) {
    assert_equals(SPARKEY_SUCCESS, sparkey_logiter_hashnext(myiter, myhashreader));
    if (sparkey_logiter_state(myiter) != SPARKEY_ITER_ACTIVE) {
      break;
    }
    visited++;
    uint64_t wanted_keylen = sparkey_logiter_keylen(myiter);
    uint8_t *keybuf = calloc(1 + wanted_keylen, 1);
    uint64_t actual_keylen;
    assert_equals(SPARKEY_SUCCESS, sparkey_logiter_fill_key(myiter, myreader, wanted_keylen, keybuf, &actual_keylen));
    assert_equals(wanted_keylen, actual_keylen);

    uint64_t wanted_valuelen = sparkey_logiter_valuelen(myiter);
    uint8_t *valuebuf = calloc(1 + wanted_valuelen, 1);
    uint64_t actual_valuelen;
    assert_equals(SPARKEY_SUCCESS, sparkey_logiter_fill_value(myiter, myreader, wanted_valuelen, valuebuf, &actual_valuelen));
    assert_equals(wanted_valuelen, actual_valuelen);

    assert_equals(SPARKEY_ENTRY_PUT, sparkey_logiter_type(myiter));

    int expected_id;
    const char *expected_value_prefix;
    if (visited <= expected_puts) {
      expected_id = max(num_deletes, num_puts2) + visited - 1;
      expected_value_prefix = "value";
    } else {
      expected_id = visited - expected_puts - 1;
      expected_value_prefix = "newvalue";

    }
    char expected_key[100];
    char expected_value[100];
    sprintf(expected_key, "key_%d", expected_id);
    sprintf(expected_value, "%s_%d", expected_value_prefix, expected_id);

    assert_str_equals(expected_key, (char*) keybuf);
    assert_str_equals(expected_value, (char*) valuebuf);

    free(keybuf);
    free(valuebuf);
  }
  assert_equals(expected_total, visited);

  // verify random access
  for (int i = 0; i < max(num_puts, num_puts2) + 100; i++) {
    char key[100];
    char expected_value[100];
    sprintf(key, "key_%d", i);
    assert_equals(SPARKEY_SUCCESS, sparkey_hash_get(myhashreader, (uint8_t*) key, strlen(key), myiter));
    if (i < num_puts2) {
      assert_equals(SPARKEY_ITER_ACTIVE, sparkey_logiter_state(myiter));
      sprintf(expected_value, "newvalue_%d", i);
    } else if (i >= num_deletes && i < num_puts) {
      assert_equals(SPARKEY_ITER_ACTIVE, sparkey_logiter_state(myiter));
      sprintf(expected_value, "value_%d", i);
    } else {
      assert_equals(SPARKEY_ITER_INVALID, sparkey_logiter_state(myiter));
    }

    if (sparkey_logiter_state(myiter) == SPARKEY_ITER_ACTIVE) {
      uint64_t wanted_valuelen = sparkey_logiter_valuelen(myiter);
      uint8_t *valuebuf = calloc(1 + wanted_valuelen, 1);
      uint64_t actual_valuelen;
      assert_equals(SPARKEY_SUCCESS, sparkey_logiter_fill_value(myiter, myreader, wanted_valuelen, valuebuf, &actual_valuelen));
      assert_equals(wanted_valuelen, actual_valuelen);

      assert_str_equals(expected_value, (char*) valuebuf);
      free(valuebuf);
    }
  }
  sparkey_hash_close(&myhashreader);
  sparkey_logiter_close(&myiter);
}

static void foreach_entry(sparkey_hashreader *reader, void (*fn)(const char *key, const char *value, int *count), int *count) {
  sparkey_logreader *logreader = sparkey_hash_getreader(reader);
  sparkey_logiter *iter;
  assert_equals(SPARKEY_SUCCESS, sparkey_logiter_create(&iter, logreader));
  while (1) {
    assert_equals(SPARKEY_SUCCESS, sparkey_logiter_hashnext(iter, reader));
    if (sparkey_logiter_state(iter) != SPARKEY_ITER_ACTIVE) {
      break;
    }
    uint64_t keylen = sparkey_logiter_keylen(iter);
    uint8_t *key = calloc(1 + keylen, 1);
    uint64_t actual_keylen;
    assert_equals(SPARKEY_SUCCESS, sparkey_logiter_fill_key(iter, logreader, keylen, key, &actual_keylen));
    assert_equals(keylen, actual_keylen);

    uint64_t valuelen = sparkey_logiter_valuelen(iter);
    uint8_t *value = calloc(1 + valuelen, 1);
    uint64_t actual_valuelen;
    assert_equals(SPARKEY_SUCCESS, sparkey_logiter_fill_value(iter, logreader, valuelen, value, &actual_valuelen));
    assert_equals(valuelen, actual_valuelen);

    fn((char *) key, (char *) value, count);
    free(key);
    free(value);
  }
  sparkey_logiter_close(&iter);
}

static void check_lookup(sparkey_hashreader *reader, const char *key, const char *expected_value) {
  sparkey_logreader *logreader = sparkey_hash_getreader(reader);
  sparkey_logiter *iter;
  assert_equals(SPARKEY_SUCCESS, sparkey_logiter_create(&iter, logreader));
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_get(reader, (uint8_t *) key, strlen(key), iter));
  assert_equals(SPARKEY_ITER_ACTIVE, sparkey_logiter_state(iter));
  uint64_t valuelen = sparkey_logiter_valuelen(iter);
  uint8_t *value = calloc(1 + valuelen, 1);
  uint64_t actual_valuelen;
  assert_equals(SPARKEY_SUCCESS, sparkey_logiter_fill_value(iter, logreader, valuelen, value, &actual_valuelen));
  assert_str_equals(expected_value, (char *) value);
  free(value);
  sparkey_logiter_close(&iter);
}

static int count_fds(void) {
  DIR *dir = opendir("/proc/self/fd");
  if (dir == NULL) {
    printf("Skipping fd-leak check: /proc/self/fd unavailable\n");
    return -1;
  }
  int count = 0;
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (entry->d_name[0] != '.') {
      count++;
    }
  }
  closedir(dir);
  // Subtract the directory stream that we just closed; on Linux the fd used by
  // opendir is still listed while iterating, so remove it.
  return count - 1;
}

static void verify_failed_open_leaks_no_fds(void) {
  // A file that is not a log file at all.
  FILE *fp = fopen("test-bogus.spl", "w");
  assert_equals(1, fp != NULL);
  fputs("this is not a sparkey log", fp);
  fclose(fp);

  // A valid empty log, used to test hash opens against a bogus/truncated index.
  sparkey_logwriter *writer;
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_create(&writer, "test-empty.spl", SPARKEY_COMPRESSION_NONE, 0));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(writer, 3, (uint8_t *) "key", 5, (uint8_t *) "value"));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));

  // A truncated index: valid magic and header, but no hash table.
  {
    assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("test-empty.spi", "test-empty.spl", 0));
    struct stat s;
    assert_equals(0, stat("test-empty.spi", &s));
    FILE *in = fopen("test-empty.spi", "rb");
    assert_equals(1, in != NULL);
    uint8_t *buf = malloc(s.st_size);
    assert_equals((size_t) s.st_size, fread(buf, 1, s.st_size, in));
    fclose(in);
    FILE *out = fopen("test-truncated.spi", "wb");
    assert_equals(1, out != NULL);
    // Keep the 112 byte header, drop the table.
    fwrite(buf, 1, 112, out);
    fclose(out);
    free(buf);
  }

  // Warm up, so lazily allocated library internals do not skew the counts.
  sparkey_hashreader *reader;
  sparkey_hash_open(&reader, "test-empty.spi", "test-bogus.spl");
  sparkey_hash_open(&reader, "test-truncated.spi", "test-empty.spl");

  int before = count_fds();
  if (before < 0) {
    return;
  }

  for (int i = 0; i < 1000; i++) {
    // Not-a-hash-file index.
    assert_equals(SPARKEY_WRONG_HASH_MAGIC_NUMBER, sparkey_hash_open(&reader, "test-bogus.spl", "test-empty.spl"));
    // Missing index.
    assert_equals(SPARKEY_FILE_NOT_FOUND, sparkey_hash_open(&reader, "does-not-exist.spi", "test-empty.spl"));
    // Index too small for the hash table it declares.
    assert_equals(SPARKEY_HASH_TOO_SMALL, sparkey_hash_open(&reader, "test-truncated.spi", "test-empty.spl"));
    // Missing log.
    assert_equals(SPARKEY_FILE_NOT_FOUND, sparkey_hash_open(&reader, "test-empty.spi", "does-not-exist.spl"));
    // Corrupt log.
    assert_equals(SPARKEY_WRONG_LOG_MAGIC_NUMBER, sparkey_hash_open(&reader, "test-empty.spi", "test-bogus.spl"));
    // Failed hash write against a corrupt log must not leak either.
    assert_equals(SPARKEY_WRONG_LOG_MAGIC_NUMBER, sparkey_hash_write("test-out.spi", "test-bogus.spl", 0));
  }

  int after = count_fds();
  assert_equals(before, after);
  printf("Failed opens/publishes leaked no file descriptors (%d -> %d)\n", before, after);
}

static int count_entries_cb_called = 0;
static void count_entry(const char *key, const char *value, int *count) {
  (void) key;
  (void) value;
  (*count)++;
  count_entries_cb_called++;
}

static void verify_publish_is_online_and_durable(void) {
  // Build an initial log + index with one key.
  sparkey_logwriter *writer;
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_create(&writer, "testpub.spl", SPARKEY_COMPRESSION_NONE, 0));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(writer, 3, (uint8_t *) "old", 8, (uint8_t *) "oldvalue"));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("testpub.spi", "testpub.spl", 0));

  // Append more data to the log, then rebuild the index. A new opener must
  // see the newly appended key too.
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_append(&writer, "testpub.spl"));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(writer, 3, (uint8_t *) "new", 8, (uint8_t *) "newvalue"));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("testpub.spi", "testpub.spl", 0));

  sparkey_hashreader *reader;
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_open(&reader, "testpub.spi", "testpub.spl"));
  check_lookup(reader, "old", "oldvalue");
  check_lookup(reader, "new", "newvalue");

  // A reader opened before a rebuild keeps seeing the previous complete index.
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_append(&writer, "testpub.spl"));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(writer, 5, (uint8_t *) "newer", 10, (uint8_t *) "newervalue"));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("testpub.spi", "testpub.spl", 0));

  // The already-open reader was built against the old log data_end; it must
  // still be fully usable and consistent.
  check_lookup(reader, "old", "oldvalue");
  check_lookup(reader, "new", "newvalue");
  int count = 0;
  foreach_entry(reader, count_entry, &count);
  assert_equals(2, count);
  sparkey_hash_close(&reader);

  // A fresh opener sees all keys, including the one appended during rebuild.
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_open(&reader, "testpub.spi", "testpub.spl"));
  check_lookup(reader, "old", "oldvalue");
  check_lookup(reader, "new", "newvalue");
  check_lookup(reader, "newer", "newervalue");
  count = 0;
  foreach_entry(reader, count_entry, &count);
  assert_equals(3, count);
  sparkey_hash_close(&reader);

  // No temporary files should be left behind after a successful publish.
  DIR *dir = opendir(".");
  assert_equals(1, dir != NULL);
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (strstr(entry->d_name, "testpub.spi.tmp.") != NULL) {
      printf("Found leftover temporary file: %s\n", entry->d_name);
      exit(1);
    }
  }
  closedir(dir);
}

static void verify_failed_publish_keeps_old_index(void) {
  if (geteuid() == 0) {
    printf("Skipping failed-publish test when running as root\n");
    return;
  }

  // Work in a dedicated directory so we can make publishing fail by removing
  // write permission from it.
  assert_equals(0, mkdir("testkeepdir", 0755));

  // Create a valid log with one key, then a valid index for it.
  sparkey_logwriter *writer;
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_create(&writer, "testkeepdir/testkeep.spl", SPARKEY_COMPRESSION_NONE, 0));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(writer, 3, (uint8_t *) "key", 5, (uint8_t *) "value"));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("testkeepdir/testkeep.spi", "testkeepdir/testkeep.spl", 0));

  // Snapshot of the good index.
  struct stat before;
  assert_equals(0, stat("testkeepdir/testkeep.spi", &before));
  FILE *in = fopen("testkeepdir/testkeep.spi", "rb");
  assert_equals(1, in != NULL);
  uint8_t *original = malloc(before.st_size);
  assert_equals((size_t) before.st_size, fread(original, 1, before.st_size, in));
  fclose(in);

  // Append more data so that a rebuild actually has work to do.
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_append(&writer, "testkeepdir/testkeep.spl"));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(writer, 4, (uint8_t *) "key2", 6, (uint8_t *) "value2"));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));

  // Make the directory read-only so creating the temporary file (and thus
  // publishing) fails after the new index has been fully built in memory.
  assert_equals(0, chmod("testkeepdir", 0500));

  sparkey_returncode rc = sparkey_hash_write("testkeepdir/testkeep.spi", "testkeepdir/testkeep.spl", 0);

  // Restore permissions before inspecting/cleaning up.
  assert_equals(0, chmod("testkeepdir", 0755));

  assert_equals(1, rc != SPARKEY_SUCCESS);

  // The original index must still be present and byte-identical.
  struct stat after;
  assert_equals(0, stat("testkeepdir/testkeep.spi", &after));
  assert_equals(before.st_size, after.st_size);
  in = fopen("testkeepdir/testkeep.spi", "rb");
  assert_equals(1, in != NULL);
  uint8_t *now = malloc(after.st_size);
  assert_equals((size_t) after.st_size, fread(now, 1, after.st_size, in));
  fclose(in);
  assert_equals(0, memcmp(original, now, before.st_size));
  free(original);
  free(now);

  // And the old index still opens and serves the old key.
  sparkey_hashreader *reader;
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_open(&reader, "testkeepdir/testkeep.spi", "testkeepdir/testkeep.spl"));
  check_lookup(reader, "key", "value");
  sparkey_hash_close(&reader);

  // No half-written temporary files are left behind.
  DIR *dir = opendir("testkeepdir");
  assert_equals(1, dir != NULL);
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (strstr(entry->d_name, "testkeep.spi.tmp.") != NULL) {
      printf("Found leftover temporary file after failed publish: %s\n", entry->d_name);
      exit(1);
    }
  }
  closedir(dir);

  // Clean up the directory contents so repeated runs stay clean.
  assert_equals(0, unlink("testkeepdir/testkeep.spi"));
  assert_equals(0, unlink("testkeepdir/testkeep.spl"));
  assert_equals(0, rmdir("testkeepdir"));
}

static void verify_no_open_failures_during_rebuild(void) {
  // Seed the log/index.
  sparkey_logwriter *writer;
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_create(&writer, "testrace.spl", SPARKEY_COMPRESSION_NONE, 0));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(writer, 6, (uint8_t *) "stable", 11, (uint8_t *) "stablevalue"));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("testrace.spi", "testrace.spl", 0));

  // Get the log to append to. We append enough data that rebuilding the hash
  // takes a non-trivial amount of time.
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_append(&writer, "testrace.spl"));
  for (int i = 0; i < 20000; i++) {
    char key[64];
    char value[64];
    sprintf(key, "appendkey_%d", i);
    sprintf(value, "appendvalue_%d", i);
    assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(writer, strlen(key), (uint8_t *) key, strlen(value), (uint8_t *) value));
  }
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));

  // Two pipes: the child announces it is ready, and the parent signals stop.
  int ready_pipe[2];
  int stop_pipe[2];
  assert_equals(0, pipe(ready_pipe));
  assert_equals(0, pipe(stop_pipe));

  pid_t pid = fork();
  assert_equals(1, pid >= 0);
  if (pid == 0) {
    // Child: hammer opens against the live index until the parent says stop.
    close(ready_pipe[0]);
    close(stop_pipe[1]);

    int flags = fcntl(stop_pipe[0], F_GETFL, 0);
    assert_equals(1, flags != -1);
    assert_equals(0, fcntl(stop_pipe[0], F_SETFL, flags | O_NONBLOCK));

    char ready = 'r';
    assert_equals(1, write(ready_pipe[1], &ready, 1) == 1);
    close(ready_pipe[1]);

    int failures = 0;
    while (1) {
      char c;
      ssize_t r = read(stop_pipe[0], &c, 1);
      if (r == 0) {
        break;
      }
      if (r == 1) {
        break;
      }
      if (r < 0 && errno != EAGAIN && errno != EINTR) {
        failures++;
        break;
      }

      sparkey_hashreader *reader;
      sparkey_returncode rc = sparkey_hash_open(&reader, "testrace.spi", "testrace.spl");
      if (rc != SPARKEY_SUCCESS) {
        failures++;
        continue;
      }
      sparkey_logreader *logreader = sparkey_hash_getreader(reader);
      sparkey_logiter *iter;
      if (sparkey_logiter_create(&iter, logreader) == SPARKEY_SUCCESS) {
        if (sparkey_hash_get(reader, (uint8_t *) "stable", 6, iter) != SPARKEY_SUCCESS ||
            sparkey_logiter_state(iter) != SPARKEY_ITER_ACTIVE) {
          failures++;
        }
        sparkey_logiter_close(&iter);
      } else {
        failures++;
      }
      sparkey_hash_close(&reader);
    }
    close(stop_pipe[0]);
    exit(failures == 0 ? 0 : 1);
  }

  // Parent: wait for the child to start, then rebuild repeatedly while it
  // opens the index.
  close(ready_pipe[1]);
  close(stop_pipe[0]);
  char ready;
  assert_equals(1, read(ready_pipe[0], &ready, 1) == 1);
  assert_equals('r', ready);
  close(ready_pipe[0]);

  for (int i = 0; i < 5; i++) {
    assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("testrace.spi", "testrace.spl", 0));
  }

  // Tell the child to stop.
  char stop = 's';
  assert_equals(1, write(stop_pipe[1], &stop, 1) == 1);
  close(stop_pipe[1]);

  int status;
  assert_equals(pid, waitpid(pid, &status, 0));
  assert_equals(1, WIFEXITED(status));
  assert_equals(0, WEXITSTATUS(status));

  // Verify a final, fresh open still sees a complete index.
  sparkey_hashreader *reader;
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_open(&reader, "testrace.spi", "testrace.spl"));
  check_lookup(reader, "stable", "stablevalue");
  check_lookup(reader, "appendkey_19999", "appendvalue_19999");
  sparkey_hash_close(&reader);
}

static void verify_killed_rebuild_keeps_old_index(void) {
  // Create a log large enough that rebuilding the index takes a while, and a
  // valid index for it.
  sparkey_logwriter *writer;
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_create(&writer, "testkill.spl", SPARKEY_COMPRESSION_NONE, 0));
  for (int i = 0; i < 200000; i++) {
    char key[64];
    char value[64];
    sprintf(key, "killkey_%d", i);
    sprintf(value, "killvalue_%d", i);
    assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_put(writer, strlen(key), (uint8_t *) key, strlen(value), (uint8_t *) value));
  }
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("testkill.spi", "testkill.spl", 0));

  struct stat before;
  assert_equals(0, stat("testkill.spi", &before));
  FILE *in = fopen("testkill.spi", "rb");
  assert_equals(1, in != NULL);
  uint8_t *original = malloc(before.st_size);
  assert_equals((size_t) before.st_size, fread(original, 1, before.st_size, in));
  fclose(in);

  // Kill a rebuild process mid-flight, repeatedly, at increasing delays so
  // that the kill lands at different points of the rebuild.
  for (int attempt = 1; attempt <= 5; attempt++) {
    pid_t pid = fork();
    assert_equals(1, pid >= 0);
    if (pid == 0) {
      sparkey_hash_write("testkill.spi", "testkill.spl", 0);
      _exit(0);
    }
    // Busy-wait a short, attempt-dependent amount of time, then kill.
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    long target_ns = (long) attempt * 3000000L; // 3ms, 6ms, ...
    while (1) {
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      long elapsed = (now.tv_sec - start.tv_sec) * 1000000000L + (now.tv_nsec - start.tv_nsec);
      if (elapsed >= target_ns) {
        break;
      }
    }
    kill(pid, SIGKILL);
    int status;
    assert_equals(pid, waitpid(pid, &status, 0));

    // Whether or not the kill landed before the rename, the index at the
    // published path must be a complete, readable index that still contains
    // the old keys.
    sparkey_hashreader *reader;
    assert_equals(SPARKEY_SUCCESS, sparkey_hash_open(&reader, "testkill.spi", "testkill.spl"));
    check_lookup(reader, "killkey_0", "killvalue_0");
    check_lookup(reader, "killkey_199999", "killvalue_199999");
    sparkey_hash_close(&reader);
  }

  // After all the kills, a full rebuild must still work and produce the same
  // content.
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("testkill.spi", "testkill.spl", 0));
  sparkey_hashreader *reader;
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_open(&reader, "testkill.spi", "testkill.spl"));
  check_lookup(reader, "killkey_12345", "killvalue_12345");
  sparkey_hash_close(&reader);

  free(original);

  // Clean up any temporary files left by killed rebuilds. They must not be
  // reachable at the published name, but they may remain on disk.
  DIR *dir = opendir(".");
  assert_equals(1, dir != NULL);
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (strstr(entry->d_name, "testkill.spi.tmp.") != NULL) {
      unlink(entry->d_name);
    }
  }
  closedir(dir);
}

void verify_files_closed() {
  // Verify that SPARKEY_FILE_IDENTIFIER_MISMATCH is returned appropriately.
  sparkey_logwriter *writer;
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_create(&writer, "test1.spl",
    SPARKEY_COMPRESSION_NONE, 4096));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));
  assert_equals(1, writer == NULL);

  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_create(&writer, "test2.spl",
    SPARKEY_COMPRESSION_NONE, 4096));
  assert_equals(SPARKEY_SUCCESS, sparkey_logwriter_close(&writer));
  assert_equals(1, writer == NULL);

  // Now create a hash for test1.
  assert_equals(SPARKEY_SUCCESS, sparkey_hash_write("test1.spi", "test1.spl", 0));

  // and try to open the wrong files:
  sparkey_hashreader* reader;
  sparkey_returncode rc = sparkey_hash_open(
    &reader,
    "test1.spi",
    "test2.spl"
  );

  assert_equals(SPARKEY_FILE_IDENTIFIER_MISMATCH, rc);
}

int main() {
  verify(SPARKEY_COMPRESSION_NONE, 0, 0, 0, 0, 0);
  verify(SPARKEY_COMPRESSION_NONE, 0, 0, 1, 0, 0);
  verify(SPARKEY_COMPRESSION_NONE, 0, 0, 100, 0, 0);
  verify(SPARKEY_COMPRESSION_NONE, 0, 0, 0, 100, 0);
  verify(SPARKEY_COMPRESSION_NONE, 0, 0, 0, 0, 100);
  verify(SPARKEY_COMPRESSION_NONE, 0, 0, 100, 10, 5);

  for (sparkey_compression_type t = SPARKEY_COMPRESSION_SNAPPY; t <= SPARKEY_COMPRESSION_ZSTD; t++) {
    verify(t, 10, 0, 100, 0, 0);
    verify(t, 20, 0, 100, 0, 0);
    verify(t, 100, 0, 100, 0, 0);
    verify(t, 100, 0, 1000, 0, 0);
    verify(t, 1000, 0, 1000, 0, 0);

    verify(t, 100, 0, 1000, 100, 0);
    verify(t, 100, 0, 1000, 100, 50);

    verify(t, 100, 4, 1000, 0, 0);
    verify(t, 100, 8, 1000, 0, 0);
  }

  verify_files_closed();

  verify_failed_open_leaks_no_fds();
  verify_publish_is_online_and_durable();
  verify_failed_publish_keeps_old_index();
  verify_no_open_failures_during_rebuild();
  verify_killed_rebuild_keeps_old_index();

  printf("Success!\n");
}

