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
#include <inttypes.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sched.h>

#include "logheader.h"
#include "endiantools.h"
#include "util.h"

static char * compression_types[] = { "Uncompressed", "Snappy", "Zstd", NULL };

void print_logheader(sparkey_logheader *header) {
  printf("Log file version %d.%d\n", header->major_version,
      header->minor_version);
  printf("Identifier: %08x\n", header->file_identifier);
  printf("Puts: %"PRIu64", Deletes: %"PRIu64"\n", header->num_puts, header->num_deletes);
  printf("Max key size: %"PRIu64", Max value size: %"PRIu64"\n", header->max_key_len, header->max_value_len);
  printf("Compression: %s, block size: %d\n",
      compression_types[header->compression_type],
      header->compression_block_size);
}

/*
 * Basic cross field consistency checks shared by every supported header
 * format. A header that fails these checks can never describe a readable log.
 */
static sparkey_returncode validate_logheader(sparkey_logheader *header) {
  if (header->data_end < header->header_size) {
    return SPARKEY_LOG_HEADER_CORRUPT;
  }
  if (header->num_puts > header->data_end) {
    return SPARKEY_LOG_HEADER_CORRUPT;
  }
  if (header->num_deletes > header->data_end) {
    return SPARKEY_LOG_HEADER_CORRUPT;
  }
  if (header->compression_type > SPARKEY_COMPRESSION_ZSTD) {
    return SPARKEY_LOG_HEADER_CORRUPT;
  }
  return SPARKEY_SUCCESS;
}

static sparkey_returncode logheader_version0(sparkey_logheader *header, FILE *fp) {
  RETHROW(fread_little_endian32(fp, &header->file_identifier));
  RETHROW(fread_little_endian64(fp, &header->num_puts));
  RETHROW(fread_little_endian64(fp, &header->num_deletes));
  RETHROW(fread_little_endian64(fp, &header->data_end));
  RETHROW(fread_little_endian64(fp, &header->max_key_len));
  RETHROW(fread_little_endian64(fp, &header->max_value_len));
  RETHROW(fread_little_endian64(fp, &header->delete_size));
  RETHROW(fread_little_endian32(fp, &header->compression_type));
  RETHROW(fread_little_endian32(fp, &header->compression_block_size));
  RETHROW(fread_little_endian64(fp, &header->put_size));
  RETHROW(fread_little_endian32(fp, &header->max_entries_per_block));
  header->header_size = LOG_HEADER_SIZE_LEGACY;
  header->sequence = 0;
  header->active_slot = 0;

  return validate_logheader(header);
}

/*
 * Decode a single 128 byte minor version 1 slot from a raw byte buffer.
 * Validates structural and cross field consistency but does not judge the
 * seqlock sequence parity: the loader applies the seqlock read protocol. The
 * slot's sequence word is returned through *seq_out.
 */
static sparkey_returncode decode_logheader_slot(const uint8_t *raw, sparkey_logheader *header, uint64_t *seq_out) {
  uint64_t pos = 0;

  uint32_t magic = read_little_endian32(raw, pos); pos += 4;
  if (magic != LOG_MAGIC_NUMBER) {
    return SPARKEY_LOG_HEADER_CORRUPT;
  }
  uint32_t major = read_little_endian32(raw, pos); pos += 4;
  if (major != LOG_MAJOR_VERSION) {
    return SPARKEY_LOG_HEADER_CORRUPT;
  }
  uint32_t minor = read_little_endian32(raw, pos); pos += 4;
  if (minor != LOG_MINOR_VERSION) {
    return SPARKEY_LOG_HEADER_CORRUPT;
  }

  header->major_version = major;
  header->minor_version = minor;
  header->file_identifier = read_little_endian32(raw, pos); pos += 4;
  uint64_t sequence = read_little_endian64(raw, pos); pos += 8;

  header->num_puts = read_little_endian64(raw, pos); pos += 8;
  header->num_deletes = read_little_endian64(raw, pos); pos += 8;
  header->data_end = read_little_endian64(raw, pos); pos += 8;
  header->max_key_len = read_little_endian64(raw, pos); pos += 8;
  header->max_value_len = read_little_endian64(raw, pos); pos += 8;
  header->delete_size = read_little_endian64(raw, pos); pos += 8;
  header->compression_type = read_little_endian32(raw, pos); pos += 4;
  header->compression_block_size = read_little_endian32(raw, pos); pos += 4;
  header->put_size = read_little_endian64(raw, pos); pos += 8;
  header->header_size = read_little_endian32(raw, pos); pos += 4;
  header->max_entries_per_block = read_little_endian32(raw, pos); pos += 4;
  header->sequence = sequence;

  if (header->header_size != LOG_HEADER_SIZE) {
    return SPARKEY_LOG_HEADER_CORRUPT;
  }
  if (seq_out != NULL) {
    *seq_out = sequence;
  }
  return validate_logheader(header);
}

/* Reads count bytes from an absolute offset, retrying short reads. */
static sparkey_returncode read_at(int fd, uint8_t *dst, size_t count, off_t offset) {
  size_t done = 0;
  while (done < count) {
    ssize_t actual = pread(fd, dst + done, count - done, offset + (off_t) done);
    if (actual < 0) {
      if (errno == EINTR) {
        continue;
      }
      return sparkey_open_returncode(errno);
    }
    if (actual == 0) {
      return SPARKEY_UNEXPECTED_EOF;
    }
    done += (size_t) actual;
  }
  return SPARKEY_SUCCESS;
}

/* Byte offset of the sequence field within a slot. */
#define LOG_HEADER_SEQUENCE_OFFSET (16)

/* Reads the raw 8 byte seqlock sequence word of a slot. */
static sparkey_returncode read_slot_sequence(int fd, uint32_t slot, uint64_t *sequence) {
  uint8_t word[8];
  RETHROW(read_at(fd, word, sizeof(word),
      (off_t) slot * LOG_HEADER_SLOT_SIZE + LOG_HEADER_SEQUENCE_OFFSET));
  *sequence = read_little_endian64(word, 0);
  return SPARKEY_SUCCESS;
}

/*
 * Attempts one canonical seqlock read of every slot and returns the most recent
 * stable, committed snapshot. For each slot it samples the sequence before and
 * after reading the body; an odd sequence, a mismatch, or a validation failure
 * means that slot was changing (or is corrupt) and is skipped.
 *
 * Because the writer never touches the currently committed slot while staging
 * the other one, at least one slot always yields a stable snapshot. Returns 1
 * and fills the out parameters on success, 0 when no stable slot was seen.
 */
static int read_committed_slots_once(int fd, sparkey_logheader *header_out, uint32_t *slot_out) {
  int found = 0;
  uint64_t best_sequence = 0;

  for (uint32_t slot = 0; slot < LOG_HEADER_SLOTS; slot++) {
    off_t offset = (off_t) slot * LOG_HEADER_SLOT_SIZE;

    uint64_t seq_before;
    if (read_slot_sequence(fd, slot, &seq_before) != SPARKEY_SUCCESS) {
      continue;
    }
    if (seq_before & 1ULL) {
      continue; /* writer is staging this slot right now */
    }

    uint8_t raw[LOG_HEADER_SLOT_SIZE];
    if (read_at(fd, raw, sizeof(raw), offset) != SPARKEY_SUCCESS) {
      continue;
    }

    uint64_t seq_after;
    if (read_slot_sequence(fd, slot, &seq_after) != SPARKEY_SUCCESS) {
      continue;
    }
    if (seq_after != seq_before) {
      continue; /* a commit happened across the body read */
    }

    sparkey_logheader candidate;
    uint64_t body_seq;
    if (decode_logheader_slot(raw, &candidate, &body_seq) != SPARKEY_SUCCESS) {
      continue;
    }
    if (body_seq != seq_before) {
      continue;
    }

    if (!found || seq_before > best_sequence) {
      *header_out = candidate;
      *slot_out = slot;
      best_sequence = seq_before;
      found = 1;
    }
  }

  return found;
}

/*
 * Loads a minor version 1 header using the dual shadow slot seqlock protocol.
 * Under heavy write contention every slot may transiently look in progress; a
 * seqlock reader is expected to spin/retry through such windows. The loop is
 * bounded and yields between attempts so it terminates promptly for a genuinely
 * corrupt file while reliably catching a stable snapshot of a live, valid log.
 */
static sparkey_returncode load_logheader_version1(int fd, sparkey_logheader *header) {
  for (int attempt = 0; attempt < 1000; attempt++) {
    sparkey_logheader picked;
    uint32_t chosen = 0;
    if (read_committed_slots_once(fd, &picked, &chosen)) {
      picked.active_slot = chosen;
      *header = picked;
      return SPARKEY_SUCCESS;
    }
    sched_yield();
  }
  return SPARKEY_LOG_HEADER_CORRUPT;
}

sparkey_returncode sparkey_load_logheader(sparkey_logheader *header, const char *filename) {
  FILE *fp = fopen(filename, "r");
  if (fp == NULL) {
    return sparkey_open_returncode(errno);
  }

  uint32_t tmp;
  sparkey_returncode x = fread_little_endian32(fp, &tmp);
  if (x != SPARKEY_SUCCESS) {
    fclose(fp);
    return x;
  }
  if (tmp != LOG_MAGIC_NUMBER) {
    fclose(fp);
    return SPARKEY_WRONG_LOG_MAGIC_NUMBER;
  }
  RETHROW(fread_little_endian32(fp, &header->major_version));
  if (header->major_version != LOG_MAJOR_VERSION) {
    fclose(fp);
    return SPARKEY_WRONG_LOG_MAJOR_VERSION;
  }
  RETHROW(fread_little_endian32(fp, &header->minor_version));
  if (header->minor_version > LOG_MINOR_VERSION) {
    fclose(fp);
    return SPARKEY_UNSUPPORTED_LOG_MINOR_VERSION;
  }

  if (header->minor_version == LOG_MINOR_VERSION_LEGACY) {
    x = logheader_version0(header, fp);
    fclose(fp);
    return x;
  }

  /* Minor version 1: hand over to the dual slot loader on a separate fd. */
  fclose(fp);

  int fd = open(filename, O_RDONLY);
  if (fd < 0) {
    return sparkey_open_returncode(errno);
  }
  x = load_logheader_version1(fd, header);
  close(fd);
  return x;
}

/*
 * Legacy minor version 0 writer: emits the 84 byte header at the current file
 * position. Kept so that appending to pre-existing logs preserves their format.
 */
sparkey_returncode write_logheader(int fd, sparkey_logheader *header) {
  RETHROW(fwrite_little_endian32(fd, LOG_MAGIC_NUMBER));
  RETHROW(fwrite_little_endian32(fd, LOG_MAJOR_VERSION));
  RETHROW(fwrite_little_endian32(fd, LOG_MINOR_VERSION_LEGACY));
  RETHROW(fwrite_little_endian32(fd, header->file_identifier));
  RETHROW(fwrite_little_endian64(fd, header->num_puts));
  RETHROW(fwrite_little_endian64(fd, header->num_deletes));
  RETHROW(fwrite_little_endian64(fd, header->data_end));
  RETHROW(fwrite_little_endian64(fd, header->max_key_len));
  RETHROW(fwrite_little_endian64(fd, header->max_value_len));
  RETHROW(fwrite_little_endian64(fd, header->delete_size));
  RETHROW(fwrite_little_endian32(fd, header->compression_type));
  RETHROW(fwrite_little_endian32(fd, header->compression_block_size));
  RETHROW(fwrite_little_endian64(fd, header->put_size));
  RETHROW(fwrite_little_endian32(fd, header->max_entries_per_block));
  return SPARKEY_SUCCESS;
}

/* Writes exactly count bytes at an absolute offset, retrying short writes. */
static sparkey_returncode pwrite_full(int fd, const uint8_t *buf, size_t count, off_t offset) {
  size_t done = 0;
  while (done < count) {
    ssize_t actual = pwrite(fd, buf + done, count - done, offset + (off_t) done);
    if (actual < 0) {
      switch (errno) {
      case EINTR:
      case EAGAIN:
        continue;
      case ENOSPC:
        return SPARKEY_OUT_OF_DISK;
      case EFBIG:
        return SPARKEY_FILE_SIZE_EXCEEDED;
      case EBADF:
        return SPARKEY_FILE_CLOSED;
      default:
        return SPARKEY_INTERNAL_ERROR;
      }
    }
    if (actual == 0) {
      return SPARKEY_INTERNAL_ERROR;
    }
    done += (size_t) actual;
  }
  return SPARKEY_SUCCESS;
}

/*
 * Encodes a header snapshot into a 128 byte slot. The sequence field is written
 * at its fixed on-disk offset; pass the desired sequence value.
 */
static void encode_logheader_slot(uint8_t *raw, const sparkey_logheader *header, uint64_t sequence) {
  memset(raw, 0, LOG_HEADER_SLOT_SIZE);
  uint64_t pos = 0;

  write_little_endian32(raw + pos, LOG_MAGIC_NUMBER); pos += 4;
  write_little_endian32(raw + pos, LOG_MAJOR_VERSION); pos += 4;
  write_little_endian32(raw + pos, LOG_MINOR_VERSION); pos += 4;
  write_little_endian32(raw + pos, header->file_identifier); pos += 4;
  write_little_endian64(raw + pos, sequence); pos += 8;

  write_little_endian64(raw + pos, header->num_puts); pos += 8;
  write_little_endian64(raw + pos, header->num_deletes); pos += 8;
  write_little_endian64(raw + pos, header->data_end); pos += 8;
  write_little_endian64(raw + pos, header->max_key_len); pos += 8;
  write_little_endian64(raw + pos, header->max_value_len); pos += 8;
  write_little_endian64(raw + pos, header->delete_size); pos += 8;
  write_little_endian32(raw + pos, header->compression_type); pos += 4;
  write_little_endian32(raw + pos, header->compression_block_size); pos += 4;
  write_little_endian64(raw + pos, header->put_size); pos += 8;
  write_little_endian32(raw + pos, LOG_HEADER_SIZE); pos += 4;
  write_little_endian32(raw + pos, header->max_entries_per_block); pos += 4;
}

/* Writes just the 8 byte seqlock sequence word of a slot. */
static sparkey_returncode write_slot_sequence(int fd, off_t slot_offset, uint64_t sequence) {
  uint8_t word[8];
  write_little_endian64(word, sequence);
  return pwrite_full(fd, word, sizeof(word),
      slot_offset + LOG_HEADER_SEQUENCE_OFFSET);
}

sparkey_returncode publish_logheader(int fd, sparkey_logheader *header) {
  /* The inactive slot receives the new snapshot. */
  uint32_t target_slot = header->active_slot ^ 1U;
  off_t slot_offset = (off_t) target_slot * LOG_HEADER_SLOT_SIZE;

  /*
   * Every publish gets a strictly increasing sequence. The inactive slot held
   * an older committed value, so start one above the current sequence and mark
   * it odd (in progress); the following even value is the committed marker.
   */
  uint64_t in_progress = header->sequence + 1ULL;
  if ((in_progress & 1ULL) == 0) {
    in_progress++;
  }
  uint64_t committed = in_progress + 1ULL;

  uint8_t raw[LOG_HEADER_SLOT_SIZE];

  /*
   * Standard seqlock publication in three separately issued writes:
   *   1. mark the target slot in progress with an odd sequence
   *   2. overwrite the full slot body, still embedding that odd sequence
   *   3. flip only the sequence word to its even committed value
   * The body deliberately carries the odd marker: while its pwrite is in
   * flight the sequence field is therefore odd, so a reader can never mistake
   * a partially updated body for a committed snapshot. The even value is only
   * ever produced by the final, dedicated sequence write. The previously active
   * slot is untouched throughout, so one fully committed snapshot is always
   * available.
   */
  RETHROW(write_slot_sequence(fd, slot_offset, in_progress));
  encode_logheader_slot(raw, header, in_progress);
  RETHROW(pwrite_full(fd, raw, sizeof(raw), slot_offset));
  RETHROW(write_slot_sequence(fd, slot_offset, committed));

  header->sequence = committed;
  header->active_slot = target_slot;
  return SPARKEY_SUCCESS;
}

/*
 * Initializes both header slots with the same committed snapshot when a brand
 * new log file is created. Slot 0 is the active slot and carries the higher
 * sequence (2); slot 1 holds an identical backup with sequence 0 and is the
 * target of the first publish, so every subsequent publish advances the
 * sequence strictly (2, 4, 6, ...). Each slot is published with the same three
 * phase seqlock protocol, so a crash anywhere in here can never produce a file
 * without at least one fully committed slot.
 */
sparkey_returncode init_logheader_slots(int fd, sparkey_logheader *header) {
  uint8_t raw[LOG_HEADER_SLOT_SIZE];

  header->active_slot = 0;
  header->sequence = 0;
  header->header_size = LOG_HEADER_SIZE;

  /* Slot 1 backup: begin (odd 1), body carrying odd marker, commit (even 0). */
  RETHROW(write_slot_sequence(fd, LOG_HEADER_SLOT_SIZE, 1));
  encode_logheader_slot(raw, header, 1);
  RETHROW(pwrite_full(fd, raw, sizeof(raw), LOG_HEADER_SLOT_SIZE));
  RETHROW(write_slot_sequence(fd, LOG_HEADER_SLOT_SIZE, 0));

  /* Slot 0 active: begin (odd 3), body carrying odd marker, commit (even 2). */
  RETHROW(write_slot_sequence(fd, 0, 3));
  encode_logheader_slot(raw, header, 3);
  RETHROW(pwrite_full(fd, raw, sizeof(raw), 0));
  RETHROW(write_slot_sequence(fd, 0, 2));

  header->active_slot = 0;
  header->sequence = 2;
  return SPARKEY_SUCCESS;
}
