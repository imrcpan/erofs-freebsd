/* SPDX-License-Identifier: MIT */
/* Contiguous-buffer LZ4 backend for EROFS FreeBSD. */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/endian.h>

#include <fs/erofs/compress.h>

#define EROFS_LZ4_TOKEN_LITERAL_SHIFT 4
#define EROFS_LZ4_TOKEN_MATCH_MASK    0x0f
#define EROFS_LZ4_MAX_RUN	      15
#define EROFS_LZ4_EXT_SENTINEL	      255
#define EROFS_LZ4_MIN_MATCH	      4
#define EROFS_LZ4_OFFSET_BYTES	      2

/* Slack required for the oversized literal and match copies below. */
#define EROFS_LZ4_SHORT_INPUT  (14 + EROFS_LZ4_OFFSET_BYTES)
#define EROFS_LZ4_SHORT_OUTPUT (14 + 18)

static int
lz4_finish(const uint8_t *ip, const uint8_t *iend, int partial)
{
	if (partial)
		return (0);
	while (ip < iend) {
		if (*ip != 0)
			return (EINTEGRITY);
		ip++;
	}
	return (0);
}

/* Copy a match, a word at a time when the offset allows it. */
static void
lz4_copy_match(uint8_t *d, size_t offset, size_t len)
{
	const uint8_t *s;

	s = d - offset;
	if (offset >= sizeof(uint64_t)) {
		while (len >= sizeof(uint64_t)) {
			memcpy(d, s, sizeof(uint64_t));
			d += sizeof(uint64_t);
			s += sizeof(uint64_t);
			len -= sizeof(uint64_t);
		}
	} else if (offset == 1) {
		memset(d, s[0], len);
		return;
	}
	while (len != 0) {
		len--;
		*d = *(d - offset);
		d++;
	}
}

/*
 * Whole-extent decode.  A sequence with enough slack is copied with
 * oversized moves that the next sequence overwrites; the rest stay checked.
 */
static int
lz4_decompress_full(const struct z_erofs_decompress_req *rq)
{
	const uint8_t *const start = rq->out;
	const uint8_t *ip = rq->in;
	const uint8_t *const iend = ip + rq->inputsize;
	uint8_t *op = rq->out;
	uint8_t *const oend = op + rq->outputsize;
	uint8_t *d;
	unsigned int token, value;
	size_t length, offset, n;

	for (;;) {
		if (ip >= iend)
			return (
			    op == oend ? lz4_finish(ip, iend, 0) : EINTEGRITY);
		token = *ip;
		ip++;
		length = token >> EROFS_LZ4_TOKEN_LITERAL_SHIFT;

		if (length != EROFS_LZ4_MAX_RUN &&
		    (size_t)(iend - ip) >= EROFS_LZ4_SHORT_INPUT &&
		    (size_t)(oend - op) >= EROFS_LZ4_SHORT_OUTPUT) {
			memcpy(op, ip, 16);
			op += length;
			ip += length;
			if (op == oend)
				return (lz4_finish(ip, iend, 0));
			offset = le16dec(ip);
			ip += EROFS_LZ4_OFFSET_BYTES;
			length = token & EROFS_LZ4_TOKEN_MATCH_MASK;
			if (length != EROFS_LZ4_MAX_RUN && offset >= 8 &&
			    offset <= (size_t)(op - start) &&
			    length + EROFS_LZ4_MIN_MATCH <= 18) {
				n = length + EROFS_LZ4_MIN_MATCH;
				d = op - offset;
				memcpy(op, d, 8);
				memcpy(op + 8, d + 8, 8);
				memcpy(op + 16, d + 16, 2);
				op += n;
				continue;
			}
			if (offset == 0 || offset > (size_t)(op - start))
				return (EINTEGRITY);
			if (length == EROFS_LZ4_MAX_RUN) {
				do {
					if (ip >= iend)
						return (EINTEGRITY);
					value = *ip;
					ip++;
					length += value;
				} while (value == EROFS_LZ4_EXT_SENTINEL);
			}
			length += EROFS_LZ4_MIN_MATCH;
			if (length > (size_t)(oend - op))
				return (EINTEGRITY);
			lz4_copy_match(op, offset, length);
			op += length;
			if (op == oend)
				return (lz4_finish(ip, iend, 0));
			continue;
		}

		if (length == EROFS_LZ4_MAX_RUN) {
			do {
				if (ip >= iend)
					return (EINTEGRITY);
				value = *ip;
				ip++;
				length += value;
			} while (value == EROFS_LZ4_EXT_SENTINEL);
		}
		if (length > (size_t)(iend - ip) ||
		    length > (size_t)(oend - op))
			return (EINTEGRITY);
		memcpy(op, ip, length);
		op += length;
		ip += length;
		if (op == oend)
			return (lz4_finish(ip, iend, 0));
		if (EROFS_LZ4_OFFSET_BYTES > (size_t)(iend - ip))
			return (EINTEGRITY);
		offset = le16dec(ip);
		ip += EROFS_LZ4_OFFSET_BYTES;
		if (offset == 0 || offset > (size_t)(op - start))
			return (EINTEGRITY);
		length = token & EROFS_LZ4_TOKEN_MATCH_MASK;
		if (length == EROFS_LZ4_MAX_RUN) {
			do {
				if (ip >= iend)
					return (EINTEGRITY);
				value = *ip;
				ip++;
				length += value;
			} while (value == EROFS_LZ4_EXT_SENTINEL);
		}
		length += EROFS_LZ4_MIN_MATCH;
		if (length > (size_t)(oend - op))
			return (EINTEGRITY);
		lz4_copy_match(op, offset, length);
		op += length;
		if (op == oend)
			return (lz4_finish(ip, iend, 0));
	}
}

/* A partial reference ends inside the extent, so runs are truncated. */
static int
lz4_decompress_partial(const struct z_erofs_decompress_req *rq)
{
	const uint8_t *input;
	uint8_t *output;
	unsigned int token;
	size_t length, copylen, offset, input_pos, output_pos;

	input = rq->in;
	output = rq->out;
	input_pos = 0;
	output_pos = 0;

	while (input_pos < rq->inputsize) {
		token = input[input_pos];
		input_pos++;
		length = token >> EROFS_LZ4_TOKEN_LITERAL_SHIFT;
		if (length == EROFS_LZ4_MAX_RUN) {
			unsigned int value;
			do {
				if (input_pos >= rq->inputsize)
					return (EINTEGRITY);
				value = input[input_pos];
				input_pos++;
				length += value;
			} while (value == EROFS_LZ4_EXT_SENTINEL);
		}
		if (length > rq->inputsize - input_pos)
			return (EINTEGRITY);
		copylen = MIN(length, rq->outputsize - output_pos);
		memcpy(output + output_pos, input + input_pos, copylen);
		input_pos += length;
		output_pos += copylen;
		if (output_pos == rq->outputsize)
			return (lz4_finish(input + input_pos,
			    input + rq->inputsize, rq->partial_decoding));
		if (input_pos >= rq->inputsize)
			break;
		if (EROFS_LZ4_OFFSET_BYTES > rq->inputsize - input_pos)
			return (EINTEGRITY);
		offset = le16dec(input + input_pos);
		input_pos += EROFS_LZ4_OFFSET_BYTES;
		if (offset == 0 || offset > output_pos)
			return (EINTEGRITY);
		length = token & EROFS_LZ4_TOKEN_MATCH_MASK;
		if (length == EROFS_LZ4_MAX_RUN) {
			unsigned int value;
			do {
				if (input_pos >= rq->inputsize)
					return (EINTEGRITY);
				value = input[input_pos];
				input_pos++;
				length += value;
			} while (value == EROFS_LZ4_EXT_SENTINEL);
		}
		length += EROFS_LZ4_MIN_MATCH;
		copylen = MIN(length, rq->outputsize - output_pos);
		while (copylen != 0) {
			copylen--;
			output[output_pos] = output[output_pos - offset];
			output_pos++;
		}
		if (output_pos == rq->outputsize)
			return (lz4_finish(input + input_pos,
			    input + rq->inputsize, rq->partial_decoding));
	}
	return (output_pos == rq->outputsize ?
		lz4_finish(input + input_pos, input + rq->inputsize,
		    rq->partial_decoding) :
		EINTEGRITY);
}

int
z_erofs_lz4_buffer_decompress(const struct z_erofs_decompress_req *rq)
{
	if (rq == NULL || (rq->inputsize != 0 && rq->in == NULL) ||
	    (rq->outputsize != 0 && rq->out == NULL))
		return (EINTEGRITY);
	if (rq->inputsize == 0)
		return (rq->outputsize == 0 ? 0 : EINTEGRITY);
	if (rq->partial_decoding)
		return (lz4_decompress_partial(rq));
	return (lz4_decompress_full(rq));
}
