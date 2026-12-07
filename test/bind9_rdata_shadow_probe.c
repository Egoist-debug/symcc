/*
 * Uninstrumented LD_PRELOAD diagnostic probe for BIND9 libdns RDATA hops.
 *
 * Interposes PLT calls to dns_rdata_fromwire and dns__db_addrdataset when
 * NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE=1, reporting symbolic shadow presence
 * via _sym_read_memory without mutating SymCC thread-local expression state.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <isc/buffer.h>
#include <isc/result.h>
#include <dns/db.h>
#include <dns/rdata.h>
#include <dns/rdataset.h>

typedef void *(*sym_read_memory_fn_t)(uint8_t *addr, size_t length,
				      bool little_endian);
typedef isc_result_t (*dns_rdata_fromwire_fn_t)(dns_rdata_t *rdata,
						dns_rdataclass_t rdclass,
						dns_rdatatype_t type,
						isc_buffer_t *source,
						dns_decompress_t dctx,
						isc_buffer_t *target);
typedef isc_result_t (*dns__db_addrdataset_fn_t)(
	dns_db_t *db, dns_dbnode_t *node, dns_dbversion_t *version,
	isc_stdtime_t now, dns_rdataset_t *rdataset, unsigned int options,
	dns_rdataset_t *addedrdataset DNS__DB_FLARG);

static bool probe_enabled(void) {
	static int cached = -1;
	if (cached < 0) {
		const char *env =
			getenv("NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE");
		cached = (env != NULL && *env != '\0' && strcmp(env, "0") != 0)
				 ? 1
				 : 0;
	}
	return cached == 1;
}

static size_t count_sym_bytes(sym_read_memory_fn_t fn, const uint8_t *buf,
			      size_t len) {
	size_t count = 0;
	if (fn == NULL || buf == NULL || len == 0) {
		return 0;
	}
	for (size_t i = 0; i < len; ++i) {
		if (fn((uint8_t *)(uintptr_t)(buf + i), 1, true) != NULL) {
			++count;
		}
	}
	return count;
}

isc_result_t dns_rdata_fromwire(dns_rdata_t *rdata, dns_rdataclass_t rdclass,
				dns_rdatatype_t type, isc_buffer_t *source,
				dns_decompress_t dctx, isc_buffer_t *target) {
	static dns_rdata_fromwire_fn_t real_fn = NULL;
	static sym_read_memory_fn_t sym_read_fn = NULL;
	if (real_fn == NULL) {
		real_fn = (dns_rdata_fromwire_fn_t)dlsym(RTLD_NEXT,
							 "dns_rdata_fromwire");
	}
	if (sym_read_fn == NULL) {
		sym_read_fn = (sym_read_memory_fn_t)dlsym(RTLD_DEFAULT,
							  "_sym_read_memory");
	}
	if (!probe_enabled()) {
		return real_fn(rdata, rdclass, type, source, dctx, target);
	}

	const uint8_t *src_ptr = NULL;
	unsigned int src_len = 0;
	if (source != NULL && source->base != NULL &&
	    source->active >= source->current)
	{
		src_ptr = (const uint8_t *)source->base + source->current;
		src_len = source->active - source->current;
	}
	const size_t src_sym = count_sym_bytes(sym_read_fn, src_ptr, src_len);

	const isc_result_t result =
		real_fn(rdata, rdclass, type, source, dctx, target);

	unsigned int out_len = 0;
	size_t out_sym = 0;
	if (result == ISC_R_SUCCESS && rdata != NULL && rdata->data != NULL) {
		out_len = rdata->length;
		out_sym = count_sym_bytes(sym_read_fn, rdata->data, out_len);
	}

	fprintf(stderr,
		"SHADOW_PROBE hop=dns_rdata_fromwire type=%u class=%u src_len=%u src_sym=%zu out_len=%u out_sym=%zu result=%u\n",
		(unsigned int)type, (unsigned int)rdclass, src_len, src_sym,
		out_len, out_sym, (unsigned int)result);
	return result;
}

isc_result_t dns__db_addrdataset(dns_db_t *db, dns_dbnode_t *node,
				 dns_dbversion_t *version, isc_stdtime_t now,
				 dns_rdataset_t *rdataset,
				 unsigned int options,
				 dns_rdataset_t *addedrdataset DNS__DB_FLARG) {
	static dns__db_addrdataset_fn_t real_fn = NULL;
	if (real_fn == NULL) {
		real_fn = (dns__db_addrdataset_fn_t)dlsym(
			RTLD_NEXT, "dns__db_addrdataset");
	}
	const isc_result_t result =
		real_fn(db, node, version, now, rdataset, options,
			addedrdataset DNS__DB_FLARG_PASS);
	if (probe_enabled()) {
		unsigned int rtype = 0;
		unsigned int rclass = 0;
		unsigned int ttl = 0;
		if (rdataset != NULL) {
			rtype = (unsigned int)rdataset->type;
			rclass = (unsigned int)rdataset->rdclass;
			ttl = (unsigned int)rdataset->ttl;
		}
		fprintf(stderr,
			"SHADOW_PROBE hop=dns_db_addrdataset type=%u class=%u ttl=%u result=%u\n",
			rtype, rclass, ttl, (unsigned int)result);
	}
	return result;
}
