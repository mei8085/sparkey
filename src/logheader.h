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
#ifndef SPARKEY_LOGHEADER_H_INCLUDED
#define SPARKEY_LOGHEADER_H_INCLUDED

#include <stdint.h>

#include "sparkey.h"

#define LOG_MAGIC_NUMBER (0x49b39c95)
#define LOG_MAJOR_VERSION (1)

/*
 * Minor version 0: single 84 byte header that is overwritten in place on every
 * flush. A reader can observe a torn header while a writer is rewriting it.
 *
 * Minor version 1: two independently writable 128 byte header slots stored in a
 * 256 byte header region. Each slot carries a sequence number acting as a
 * seqlock. Writers never overwrite the currently published slot; they write the
 * next snapshot into the inactive slot with an odd sequence (in progress) and
 * only flip the sequence to its even value (committed) once the whole slot is
 * durable. Readers therefore always have access to at least one fully published,
 * self consistent snapshot, even while a flush is in progress or was interrupted.
 */
#define LOG_MINOR_VERSION (1)
#define LOG_MINOR_VERSION_LEGACY (0)

/* Size of a single header slot / whole header region for the current format. */
#define LOG_HEADER_SLOT_SIZE (128)
#define LOG_HEADER_SLOTS (2)
#define LOG_HEADER_SIZE (LOG_HEADER_SLOT_SIZE * LOG_HEADER_SLOTS)

/* Size of the legacy minor version 0 header. */
#define LOG_HEADER_SIZE_LEGACY (84)

typedef struct {
  uint32_t major_version;
  uint32_t minor_version;
  uint32_t file_identifier;

  /*
   * Seqlock sequence of the currently published slot. An even value means the
   * slot is committed and self consistent, an odd value means a write was in
   * progress. Only meaningful for minor version 1.
   */
  uint64_t sequence;

  uint64_t num_puts;
  uint64_t num_deletes;
  uint64_t data_end;
  uint64_t max_key_len;
  uint64_t max_value_len;
  uint64_t delete_size;
  sparkey_compression_type compression_type;
  uint32_t compression_block_size;
  uint64_t put_size;
  uint32_t header_size;
  uint32_t max_entries_per_block;

  /* Index of the slot holding the currently published header (0 or 1). */
  uint32_t active_slot;
} sparkey_logheader;

/**
 * fills up a logheader struct based on the contents at the beginning of the file.
 * @param header header struct to fill
 * @param filename a log file
 * @returns an error code if it could not load the file.
 */
sparkey_returncode sparkey_load_logheader(sparkey_logheader *header, const char *filename);

/**
 * Dumps a human readable representation of the header to stdout
 * @param header an initialized header struct
 */
void print_logheader(sparkey_logheader *header);

/**
 * Writes a header to the current position in the file.
 * Used only for the legacy minor version 0 single header format.
 * @param fd a file descripter pointing to a file open for writing
 * @param header the header to write
 * @returns an error code if it could not write to file.
 */
sparkey_returncode write_logheader(int fd, sparkey_logheader *header);

/**
 * Publishes a new header snapshot atomically using the dual shadow slot scheme.
 * The caller must already have flushed all referenced data up to
 * header->data_end. Writes the inactive slot marked as in progress, then commits
 * it by flipping the sequence, leaving the previously published slot untouched.
 * Updates header->sequence and header->active_slot on success.
 * @param fd a file descriptor open for writing
 * @param header the header to publish
 * @returns an error code if it could not write to file.
 */
sparkey_returncode publish_logheader(int fd, sparkey_logheader *header);

/**
 * Writes the initial committed snapshot into both shadow slots of a newly
 * created minor version 1 log file. Slot 0 becomes the active slot.
 * @param fd a file descriptor open for writing, positioned at the start
 * @param header the initial header to store
 * @returns an error code if it could not write to file.
 */
sparkey_returncode init_logheader_slots(int fd, sparkey_logheader *header);

#endif
