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
#ifndef SPARKEY_INTERNAL_H
#define SPARKEY_INTERNAL_H
#include <stdint.h>

#include "sparkey.h"

#include "logheader.h"
#include "hashheader.h"
#include "buf.h"

struct sparkey_logreader {
  uint32_t open_status;
  sparkey_logheader header;
  int fd;

  uint64_t data_len;
  uint8_t *data;
};

struct sparkey_logiter {
  uint32_t open_status;
  uint32_t file_identifier;

  // position in reader
  uint64_t block_position;
  uint64_t next_block_position;
  uint64_t block_offset;
  uint64_t block_len;
  int entry_count;

  // compression buffer
  int compression_buf_allocated;
  uint8_t *compression_buf;

  // current entry
  uint64_t entry_block_position;
  uint64_t entry_block_offset;
  sparkey_entry_type type;
  sparkey_iter_state state;
  uint64_t keylen;
  uint64_t valuelen;
  uint64_t key_remaining;
  uint64_t value_remaining;
};

struct sparkey_logwriter {
  uint32_t open_status;
  sparkey_logheader header;
  int fd;

  sparkey_buf block_buf;
  uint32_t max_compressed_size;
  uint8_t *compressed;
  sparkey_buf file_buf;
  int flushed;

  int entry_count;

  /* Sticky failure state. Once any write/publish operation fails, the writer
   * is poisoned: further flush/put/delete calls return the original error and
   * the buffered bytes are never retried at a shifted file offset. */
  sparkey_returncode error;

  /* Number of bytes in the uncompressed logical record stream that belong to
   * records whose put/delete call completed successfully. This is the exact
   * length of the ordered, confirmed prefix. */
  uint64_t clean_stream_end;

  /* For SPARKEY_COMPRESSION_NONE: stream offset (relative to LOG_HEADER_SIZE)
   * of the first byte held in file_buf, and how many stream bytes have been
   * accepted by the kernel writes so far (including a partial write of the
   * buffer currently being flushed). */
  uint64_t file_buf_base;
  uint64_t disk_stream_end;

  /* Header state last successfully written to disk by a flush/create. Used to
   * restore a coherent publish boundary when a failed writer is closed. */
  sparkey_logheader committed_header;
};

struct sparkey_hashreader {
  uint32_t open_status;
  sparkey_hashheader header;
  sparkey_logreader log;

  int fd;

  uint64_t data_len;
  uint8_t *data;

};

sparkey_returncode sparkey_logreader_open_noalloc(sparkey_logreader *log, const char *filename);
void sparkey_logreader_close_nodealloc(sparkey_logreader *log);

struct sparkey_compressor {
  uint32_t (*max_compressed_size)(uint32_t block_size);
  sparkey_returncode (*decompress)(uint8_t *input, uint32_t compressed_size, uint8_t *output, uint32_t *uncompressed_size);
  sparkey_returncode (*compress)(uint8_t *input, uint32_t uncompressed_size, uint8_t *output, uint32_t *compressed_size);
};

extern struct sparkey_compressor sparkey_compressors[3];
int sparkey_uses_compressor(sparkey_compression_type t);

#endif
