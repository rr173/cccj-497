/*
 * src/resp_policy.c
 *
 * Online publication and rollback of immutable HTTP response rewrite
 * policies for HAProxy.
 *
 * The control plane maintains an ordered registry of policy versions and one
 * atomic active pointer.  A policy contains per-response-type header
 * retention lists and an externally visible marker.  The data plane selects
 * the active policy while response headers are being committed, stores the
 * immutable pointer in the stream, and never re-evaluates it for that
 * response.  Publication builds and validates a complete candidate before the
 * atomic pointer swap; a malformed publication therefore leaves the current
 * policy untouched.
 *
 * Copyright (C) 2026 HAProxy Technologies
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 */

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <haproxy/api.h>
#include <haproxy/atomic.h>
#include <haproxy/cli.h>
#include <haproxy/filters.h>
#include <haproxy/http_ana-t.h>
#include <haproxy/http_htx.h>
#include <haproxy/htx.h>
#include <haproxy/initcall.h>
#include <haproxy/list.h>
#include <haproxy/obj_type.h>
#include <haproxy/resp_policy.h>
#include <haproxy/stream-t.h>
#include <haproxy/thread.h>
#include <haproxy/tools.h>

#define RP_MAX_ID_LEN		128
#define RP_MAX_NAME_LEN		128
#define RP_MAX_VALUE_LEN	256
#define RP_MAX_RULES		24
#define RP_MAX_HEADERS		96
#define RP_MAX_RANGES		16

struct rp_status_range {
	unsigned short lo;
	unsigned short hi;
};

struct rp_rule {
	char *type;				/* response type/selector */
	char *content_type;			/* optional case-insensitive prefix */
	char *disposition;			/* optional substring */
	struct rp_status_range ranges[RP_MAX_RANGES];
	unsigned int range_count;
	unsigned char status_all;
	unsigned char keep_all;
	char *keep[RP_MAX_HEADERS];		/* lower-cased header names */
	unsigned int keep_count;
};

struct resp_policy {
	char *id;
	char *marker_name;
	char *marker_value;			/* NULL means use id */
	struct rp_rule rules[RP_MAX_RULES];
	unsigned int rule_count;
	int approved;

	struct list list;			/* global registry */

	/* Observability counters (relaxed/atomic updates from data plane). */
	unsigned long responses;
	unsigned long in_flight;
	time_t created;
};

static struct list rp_registry = LIST_HEAD_INIT(rp_registry);
static HA_RWLOCK_T rp_registry_lock = 0;
static struct resp_policy *rp_active;

/* Headers which describe HTTP framing or connection management.  HAProxy and
 * its muxes own these fields; a retention policy must never be able to remove
 * them and turn a legal response into a framing error.
 */
static const char *rp_protected_headers[] = {
	"connection",
	"content-length",
	"transfer-encoding",
	"upgrade",
	"keep-alive",
	"te",
	"trailer",
	"proxy-connection",
	"proxy-authenticate",
	"proxy-authorization",
	NULL
};

static void rp_append(char **out, const char *fmt, ...)
{
	va_list ap;
	char *add = NULL;

	va_start(ap, fmt);
	memvprintf(&add, fmt, ap);
	va_end(ap);

	if (add) {
		memprintf(out, "%s%s", *out ? *out : "", add);
		free(add);
	}
}

static int rp_is_token_char(unsigned char c)
{
	return isalnum(c) || strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

static int rp_valid_header_name(const char *s)
{
	size_t len;
	size_t i;

	if (!s)
		return 0;
	len = strlen(s);
	if (len == 0 || len > RP_MAX_NAME_LEN)
		return 0;
	for (i = 0; i < len; i++) {
		if (!rp_is_token_char((unsigned char)s[i]))
			return 0;
	}
	return 1;
}

static int rp_valid_policy_id(const char *s)
{
	size_t len;
	size_t i;

	if (!s)
		return 0;
	len = strlen(s);
	if (len == 0 || len > RP_MAX_ID_LEN)
		return 0;
	for (i = 0; i < len; i++) {
		unsigned char c = s[i];

		if (!isalnum(c) && strchr("._:-", c) == NULL)
			return 0;
	}
	return 1;
}

static int rp_valid_marker_value(const char *s)
{
	size_t len;
	size_t i;

	if (!s || !*s)
		return 0;
	len = strlen(s);
	if (len > RP_MAX_VALUE_LEN)
		return 0;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c < 0x20 || c == 0x7f || c == '\r' || c == '\n')
			return 0;
	}
	return 1;
}

static int rp_is_protected_header(const char *name)
{
	const char **p;

	for (p = rp_protected_headers; *p; p++) {
		if (strcasecmp(name, *p) == 0)
			return 1;
	}
	return 0;
}

static int rp_is_protected_header_ist(const struct ist name)
{
	const char **p;
	size_t len;

	for (p = rp_protected_headers; *p; p++) {
		len = strlen(*p);
		if (name.len == len && strncasecmp(name.ptr, *p, len) == 0)
			return 1;
	}
	return 0;
}

static char *rp_lower_dup(const char *s)
{
	char *r;
	char *p;

	r = strdup(s);
	if (!r)
		return NULL;
	for (p = r; *p; p++)
		*p = (char)tolower((unsigned char)*p);
	return r;
}

static int rp_contains_ci(const struct ist haystack, const char *needle)
{
	size_t nlen = strlen(needle);
	size_t i;

	if (nlen == 0 || haystack.len < nlen)
		return 0;
	for (i = 0; i + nlen <= haystack.len; i++) {
		if (strncasecmp(haystack.ptr + i, needle, nlen) == 0)
			return 1;
	}
	return 0;
}

static int rp_starts_ci(const struct ist value, const char *prefix)
{
	size_t plen = strlen(prefix);

	return value.len >= plen && strncasecmp(value.ptr, prefix, plen) == 0;
}

static struct ist rp_find_header_value(struct htx *htx, const char *name)
{
	struct htx_blk *blk;
	struct ist wanted = ist(name);

	for (blk = htx_get_first_blk(htx); blk; blk = htx_get_next_blk(htx, blk)) {
		if (htx_get_blk_type(blk) != HTX_BLK_HDR)
			continue;
		if (isteqi(htx_get_blk_name(htx, blk), wanted))
			return htx_get_blk_value(htx, blk);
	}
	return IST_NULL;
}

static void rp_policy_free(struct resp_policy *p)
{
	unsigned int i, j;

	if (!p)
		return;

	free(p->id);
	free(p->marker_name);
	free(p->marker_value);

	for (i = 0; i < p->rule_count; i++) {
		struct rp_rule *r = &p->rules[i];

		free(r->type);
		free(r->content_type);
		free(r->disposition);
		for (j = 0; j < r->keep_count; j++)
			free(r->keep[j]);
	}
	free(p);
}

static struct resp_policy *rp_find_locked(const char *id)
{
	struct resp_policy *p;

	list_for_each_entry(p, &rp_registry, list) {
		if (strcmp(p->id, id) == 0)
			return p;
	}
	return NULL;
}

static int rp_add_header_list(struct rp_rule *r, const char *list, char **err)
{
	char *tmp;
	char *save = NULL;
	char *tok;

	tmp = strdup(list);
	if (!tmp) {
		memprintf(err, "out of memory while parsing header list");
		return -1;
	}

	for (tok = strtok_r(tmp, ",", &save); tok;
	     tok = strtok_r(NULL, ",", &save)) {
		char *end;

		while (*tok == ' ' || *tok == '\t')
			tok++;
		end = tok + strlen(tok);
		while (end > tok && (end[-1] == ' ' || end[-1] == '\t'))
			*--end = '\0';
		if (!*tok)
			continue;

		if (!rp_valid_header_name(tok)) {
			memprintf(err, "invalid HTTP header name '%s'", tok);
			free(tmp);
			return -1;
		}
		/* Protected framing names may appear in a policy's retention
		 * list; rp_header_allowed() always keeps them anyway.
		 */
		if (r->keep_count >= RP_MAX_HEADERS) {
			memprintf(err, "too many retained headers (maximum %d)", RP_MAX_HEADERS);
			free(tmp);
			return -1;
		}
		r->keep[r->keep_count] = rp_lower_dup(tok);
		if (!r->keep[r->keep_count]) {
			memprintf(err, "out of memory while copying header name");
			free(tmp);
			return -1;
		}
		r->keep_count++;
	}

	free(tmp);
	return 0;
}

static int rp_add_status_list(struct rp_rule *r, const char *list, char **err)
{
	char *tmp;
	char *save = NULL;
	char *tok;

	tmp = strdup(list);
	if (!tmp) {
		memprintf(err, "out of memory while parsing status list");
		return -1;
	}

	for (tok = strtok_r(tmp, ",", &save); tok;
	     tok = strtok_r(NULL, ",", &save)) {
		char *dash;
		long lo, hi;

		while (*tok == ' ' || *tok == '\t')
			tok++;
		if (!*tok)
			continue;

		if (!strcmp(tok, "*") || !strcasecmp(tok, "all")) {
			r->status_all = 1;
			continue;
		}

		dash = strchr(tok, '-');
		if (dash) {
			*dash = '\0';
			lo = strtol(tok, NULL, 10);
			hi = strtol(dash + 1, NULL, 10);
		}
		else if (strlen(tok) == 3 &&
			 tolower((unsigned char)tok[1]) == 'x' &&
			 tolower((unsigned char)tok[2]) == 'x' &&
			 isdigit((unsigned char)tok[0])) {
			lo = (tok[0] - '0') * 100;
			hi = lo + 99;
		}
		else if (strlen(tok) == 1 && isdigit((unsigned char)tok[0])) {
			lo = (tok[0] - '0') * 100;
			hi = lo + 99;
		}
		else {
			lo = hi = strtol(tok, NULL, 10);
		}

		if (lo < 100 || hi > 599 || lo > hi) {
			memprintf(err, "invalid HTTP status selector '%s'", tok);
			free(tmp);
			return -1;
		}
		if (r->range_count >= RP_MAX_RANGES) {
			memprintf(err, "too many status ranges (maximum %d)", RP_MAX_RANGES);
			free(tmp);
			return -1;
		}
		r->ranges[r->range_count].lo = (unsigned short)lo;
		r->ranges[r->range_count].hi = (unsigned short)hi;
		r->range_count++;
	}

	free(tmp);
	return 0;
}

static struct rp_rule *rp_new_rule(struct resp_policy *p, const char *type,
				   char **err)
{
	struct rp_rule *r;

	if (p->rule_count >= RP_MAX_RULES) {
		memprintf(err, "too many response type rules (maximum %d)", RP_MAX_RULES);
		return NULL;
	}
	r = &p->rules[p->rule_count++];
	memset(r, 0, sizeof(*r));
	r->type = strdup(type && *type ? type : "default");
	if (!r->type) {
		memprintf(err, "out of memory while copying response type");
		p->rule_count--;
		return NULL;
	}
	return r;
}

static int rp_is_option_word(const char *s)
{
	static const char *known[] = {
		"rule", "marker", "marker-name", "marker-value",
		"keep", "keep-headers", "headers", "default-keep",
		"status", "statuses", "codes", "content-type", "content_type",
		"disposition", "allow-all", "all-headers", NULL
	};
	const char **p;

	for (p = known; *p; p++) {
		if (!strcmp(s, *p))
			return 1;
	}
	return 0;
}

/* Parse the definition following "response-policy publish <id>".  The vector
 * starts at the version id.  On success *out is a fully populated, immutable
 * candidate.  On failure *out is not modified and the candidate is freed.
 */
static int rp_parse_definition(char **args, int pos, struct resp_policy **out,
			       char **err)
{
	struct resp_policy *p;
	struct rp_rule *cur = NULL;

	*out = NULL;
	p = calloc(1, sizeof(*p));
	if (!p) {
		memprintf(err, "out of memory allocating policy");
		return -1;
	}
	p->approved = 1;
	p->marker_name = strdup("X-Response-Policy");
	if (!p->marker_name)
		goto oom;

	if (!args[pos] || !*args[pos]) {
		memprintf(err, "missing policy version id");
		goto fail;
	}
	if (!rp_valid_policy_id(args[pos])) {
		memprintf(err, "invalid policy version id '%s' (use letters, digits, '.', '_', ':' or '-')",
			  args[pos]);
		goto fail;
	}
	p->id = strdup(args[pos]);
	if (!p->id)
		goto oom;
	p->marker_value = strdup(p->id);
	if (!p->marker_value)
		goto oom;
	pos++;

	while (args[pos] && *args[pos]) {
		const char *kw = args[pos++];

		if (!strcmp(kw, "marker") || !strcmp(kw, "marker-name")) {
			const char *name;
			const char *value;

			if (!args[pos] || !*args[pos]) {
				memprintf(err, "'%s' requires a header name", kw);
				goto fail;
			}
			name = args[pos++];
			if (!rp_valid_header_name(name) || rp_is_protected_header(name)) {
				memprintf(err, "invalid or protected marker header name '%s'", name);
				goto fail;
			}
			free(p->marker_name);
			p->marker_name = strdup(name);
			if (!p->marker_name)
				goto oom;

			/* "marker <name>" uses the version id as value.  A
			 * following non-option token is an explicit value.
			 */
			if (!strcmp(kw, "marker") && args[pos] && *args[pos] &&
			    !rp_is_option_word(args[pos])) {
				value = args[pos++];
				if (!rp_valid_marker_value(value)) {
					memprintf(err, "invalid marker value");
					goto fail;
				}
				free(p->marker_value);
				p->marker_value = strdup(value);
				if (!p->marker_value)
					goto oom;
			}
		}
		else if (!strcmp(kw, "marker-value")) {
			const char *value = args[pos];

			if (!value || !*value || !rp_valid_marker_value(value)) {
				memprintf(err, "'marker-value' requires a valid value");
				goto fail;
			}
			pos++;
			free(p->marker_value);
			p->marker_value = strdup(value);
			if (!p->marker_value)
				goto oom;
		}
		else if (!strcmp(kw, "rule")) {
			const char *type = args[pos];

			if (!type || !*type) {
				memprintf(err, "'rule' requires a response type");
				goto fail;
			}
			pos++;
			cur = rp_new_rule(p, type, err);
			if (!cur)
				goto fail;
		}
		else if (!strcmp(kw, "default-keep")) {
			const char *list = args[pos];

			if (!list || !*list) {
				memprintf(err, "'default-keep' requires a comma-separated header list");
				goto fail;
			}
			pos++;
			cur = rp_new_rule(p, "default", err);
			if (!cur || rp_add_header_list(cur, list, err) < 0)
				goto fail;
		}
		else if (!strcmp(kw, "keep") || !strcmp(kw, "keep-headers") ||
			 !strcmp(kw, "headers")) {
			const char *list = args[pos];

			if (!list || !*list) {
				memprintf(err, "'%s' requires a comma-separated header list", kw);
				goto fail;
			}
			pos++;
			if (!cur)
				cur = rp_new_rule(p, "default", err);
			if (!cur || rp_add_header_list(cur, list, err) < 0)
				goto fail;
		}
		else if (!strcmp(kw, "status") || !strcmp(kw, "statuses") ||
			 !strcmp(kw, "codes")) {
			const char *list = args[pos];

			if (!list || !*list) {
				memprintf(err, "'%s' requires a status list", kw);
				goto fail;
			}
			pos++;
			if (!cur)
				cur = rp_new_rule(p, "default", err);
			if (!cur || rp_add_status_list(cur, list, err) < 0)
				goto fail;
		}
		else if (!strcmp(kw, "content-type") || !strcmp(kw, "content_type")) {
			const char *value = args[pos];

			if (!value || !*value) {
				memprintf(err, "'%s' requires a content-type prefix", kw);
				goto fail;
			}
			pos++;
			if (!cur)
				cur = rp_new_rule(p, "default", err);
			if (!cur)
				goto fail;
			free(cur->content_type);
			cur->content_type = rp_lower_dup(value);
			if (!cur->content_type)
				goto oom;
		}
		else if (!strcmp(kw, "disposition")) {
			const char *value = args[pos];

			if (!value || !*value) {
				memprintf(err, "'disposition' requires a value (for example 'attachment')");
				goto fail;
			}
			pos++;
			if (!cur)
				cur = rp_new_rule(p, "default", err);
			if (!cur)
				goto fail;
			free(cur->disposition);
			cur->disposition = rp_lower_dup(value);
			if (!cur->disposition)
				goto oom;
		}
		else if (!strcmp(kw, "allow-all") || !strcmp(kw, "all-headers")) {
			if (!cur)
				cur = rp_new_rule(p, "default", err);
			if (!cur)
				goto fail;
			cur->keep_all = 1;
		}
		else {
			memprintf(err, "unknown response-policy keyword '%s'", kw);
			goto fail;
		}
	}

	/* A marker-only policy is a valid passthrough version. */
	if (p->rule_count == 0) {
		cur = rp_new_rule(p, "default", err);
		if (!cur)
			goto fail;
		cur->keep_all = 1;
	}

	*out = p;
	return 0;

oom:
	memprintf(err, "out of memory while building response policy");
fail:
	rp_policy_free(p);
	return -1;
}

static int rp_rule_status_matches(const struct rp_rule *r, short status)
{
	unsigned int i;

	if (r->status_all)
		return 1;
	for (i = 0; i < r->range_count; i++) {
		if (status >= r->ranges[i].lo && status <= r->ranges[i].hi)
			return 1;
	}
	/* No explicit status selector means the rule applies to every status
	 * unless its named type supplies a built-in class.
	 */
	return r->range_count == 0;
}

static int rp_rule_type_matches(const struct rp_rule *r, short status,
				struct htx *htx)
{
	const char *t = r->type;
	struct ist cd, ct;

	if (!t || !*t || !strcasecmp(t, "default") ||
	    !strcasecmp(t, "all") || !strcasecmp(t, "any") ||
	    !strcasecmp(t, "other"))
		return 1;

	if (!strcasecmp(t, "download")) {
		cd = rp_find_header_value(htx, "content-disposition");
		if (rp_contains_ci(cd, "attachment"))
			return 1;
		ct = rp_find_header_value(htx, "content-type");
		if (rp_starts_ci(ct, "application/octet-stream") ||
		    rp_starts_ci(ct, "application/zip") ||
		    rp_starts_ci(ct, "application/x-zip-compressed"))
			return 1;
		return 0;
	}

	if (strlen(t) == 3 && isdigit((unsigned char)t[0]) &&
	    tolower((unsigned char)t[1]) == 'x' &&
	    tolower((unsigned char)t[2]) == 'x') {
		unsigned short lo = (t[0] - '0') * 100;

		return status >= lo && status <= lo + 99;
	}
	if (!strcasecmp(t, "success") || !strcasecmp(t, "ok"))
		return status >= 200 && status < 300;
	if (!strcasecmp(t, "redirect") || !strcasecmp(t, "redirection"))
		return status >= 300 && status < 400;
	if (!strcasecmp(t, "client-error") || !strcasecmp(t, "client_error"))
		return status >= 400 && status < 500;
	if (!strcasecmp(t, "server-error") || !strcasecmp(t, "server_error"))
		return status >= 500 && status < 600;

	/* Arbitrary rule labels are descriptive; explicit selectors decide. */
	return 1;
}

static int rp_rule_matches(const struct rp_rule *r, short status, struct htx *htx)
{
	struct ist value;

	if (!rp_rule_type_matches(r, status, htx))
		return 0;
	if (!rp_rule_status_matches(r, status))
		return 0;

	if (r->content_type) {
		value = rp_find_header_value(htx, "content-type");
		if (!rp_starts_ci(value, r->content_type))
			return 0;
	}
	if (r->disposition) {
		value = rp_find_header_value(htx, "content-disposition");
		if (!rp_contains_ci(value, r->disposition))
			return 0;
	}
	return 1;
}

static const struct rp_rule *rp_select_rule(const struct resp_policy *p,
					    short status, struct htx *htx)
{
	unsigned int i;

	for (i = 0; i < p->rule_count; i++) {
		if (rp_rule_matches(&p->rules[i], status, htx))
			return &p->rules[i];
	}
	return NULL;
}

static int rp_header_allowed(const struct rp_rule *r, const struct ist name)
{
	unsigned int i;

	if (rp_is_protected_header_ist(name))
		return 1;
	if (r->keep_all)
		return 1;
	for (i = 0; i < r->keep_count; i++) {
		if (isteqi(name, ist(r->keep[i])))
			return 1;
	}
	return 0;
}

static void rp_rewrite_headers(struct htx *htx, const struct rp_rule *rule,
			      const struct resp_policy *p)
{
	struct htx_blk *blk;
	struct ist marker_name = ist(p->marker_name);
	const char *marker_value = p->marker_value ? p->marker_value : p->id;

	/* The block pointer returned before deletion is stable because
	 * htx_remove_blk() only marks the removed slot unused and does not
	 * move the other block descriptors.
	 */
	for (blk = htx_get_first_blk(htx); blk; ) {
		struct htx_blk *next = htx_get_next_blk(htx, blk);
		enum htx_blk_type type = htx_get_blk_type(blk);

		if (type == HTX_BLK_HDR) {
			struct ist name = htx_get_blk_name(htx, blk);

			/* The policy marker is authoritative: drop any marker
			 * that a backend or an older policy may have inserted.
			 */
			if (isteqi(name, marker_name) ||
			    !rp_header_allowed(rule, name)) {
				htx_remove_blk(htx, blk);
			}
		}
		blk = next;
	}

	if (!http_add_header(htx, ist(p->marker_name), ist(marker_value), 0)) {
		ha_warning("resp_policy: unable to add marker '%s: %s' for version '%s'\n",
			   p->marker_name, marker_value, p->id);
	}
}

void resp_policy_apply_response(struct stream *s, struct http_msg *msg,
				short status)
{
	struct htx *htx;
	struct resp_policy *p;
	const struct rp_rule *rule;

	if (!s || !msg || !msg->chn || status < 200)
		return;
	if (!(msg->chn->flags & CF_ISRESP))
		return;
	/* Do not rewrite HAProxy's own applet responses (notably the built-in
	 * statistics/HTTP CLI) through the data-plane policy engine.
	 */
	if (objt_applet(s->target))
		return;

	p = HA_ATOMIC_LOAD(&rp_active);
	if (!p)
		return;

	htx = htxbuf(&msg->chn->buf);
	if (!htx || !http_get_stline(htx))
		return;

	rule = rp_select_rule(p, status, htx);
	if (!rule)
		return;

	/* Pin this exact immutable version to the stream before touching the
	 * response.  Nothing later in this response (body forwarding, chunk
	 * data or the final chunk terminator) consults the global pointer.
	 */
	if (s->resp_policy != p) {
		if (s->resp_policy)
			HA_ATOMIC_DEC(&s->resp_policy->in_flight);
		s->resp_policy = p;
		HA_ATOMIC_INC(&p->in_flight);
	}
	HA_ATOMIC_INC(&p->responses);

	rp_rewrite_headers(htx, rule, p);
}

void resp_policy_stream_free(struct stream *s)
{
	if (!s)
		return;
	if (s->resp_policy) {
		HA_ATOMIC_DEC(&s->resp_policy->in_flight);
		s->resp_policy = NULL;
	}
}

static void rp_json_escape(char **out, const char *s)
{
	const unsigned char *p = (const unsigned char *)s;

	rp_append(out, "\"");
	while (*p) {
		switch (*p) {
		case '"':
			rp_append(out, "\\\"");
			break;
		case '\\':
			rp_append(out, "\\\\");
			break;
		case '\b':
			rp_append(out, "\\b");
			break;
		case '\f':
			rp_append(out, "\\f");
			break;
		case '\n':
			rp_append(out, "\\n");
			break;
		case '\r':
			rp_append(out, "\\r");
			break;
		case '\t':
			rp_append(out, "\\t");
			break;
		default:
			if (*p < 0x20)
				rp_append(out, "\\u%04x", *p);
			else
				rp_append(out, "%c", *p);
		}
		p++;
	}
	rp_append(out, "\"");
}

static char *rp_build_show(int json)
{
	struct resp_policy *active;
	struct resp_policy *p;
	unsigned int count = 0;
	char *out = NULL;

	HA_RWLOCK_RDLOCK(OTHER_LOCK, &rp_registry_lock);
	active = HA_ATOMIC_LOAD(&rp_active);
	list_for_each_entry(p, &rp_registry, list)
		count++;

	if (json) {
		unsigned int i;

		rp_append(&out, "{\n  \"active\": ");
		if (active)
			rp_json_escape(&out, active->id);
		else
			rp_append(&out, "null");
		rp_append(&out, ",\n  \"policies\": [");

		i = 0;
		list_for_each_entry(p, &rp_registry, list) {
			unsigned int r, h, k;

			rp_append(&out, "%s\n    {\n", i ? "," : "");
			rp_append(&out, "      \"id\": ");
			rp_json_escape(&out, p->id);
			rp_append(&out, ",\n      \"approved\": %s,\n", p->approved ? "true" : "false");
			rp_append(&out, "      \"active\": %s,\n", p == active ? "true" : "false");
			rp_append(&out, "      \"responses\": %lu,\n",
				  HA_ATOMIC_LOAD(&p->responses));
			rp_append(&out, "      \"in_flight\": %lu,\n",
				  HA_ATOMIC_LOAD(&p->in_flight));
			rp_append(&out, "      \"marker\": {\"name\": ");
			rp_json_escape(&out, p->marker_name);
			rp_append(&out, ", \"value\": ");
			rp_json_escape(&out, p->marker_value ? p->marker_value : p->id);
			rp_append(&out, "},\n      \"rules\": [");

			for (r = 0; r < p->rule_count; r++) {
				const struct rp_rule *rule = &p->rules[r];

				rp_append(&out, "%s\n        {\"type\": ", r ? "," : "");
				rp_json_escape(&out, rule->type);
				rp_append(&out, ", \"status_all\": %s, \"status_ranges\": [",
					  rule->status_all ? "true" : "false");
				for (k = 0; k < rule->range_count; k++) {
					rp_append(&out, "%s[%u,%u]", k ? "," : "",
						  rule->ranges[k].lo, rule->ranges[k].hi);
				}
				rp_append(&out, "], \"content_type\": ");
				if (rule->content_type)
					rp_json_escape(&out, rule->content_type);
				else
					rp_append(&out, "null");
				rp_append(&out, ", \"disposition\": ");
				if (rule->disposition)
					rp_json_escape(&out, rule->disposition);
				else
					rp_append(&out, "null");
				rp_append(&out, ", \"keep_all\": %s, \"keep\": [",
					  rule->keep_all ? "true" : "false");
				for (h = 0; h < rule->keep_count; h++) {
					rp_append(&out, "%s", h ? ", " : "");
					rp_json_escape(&out, rule->keep[h]);
				}
				rp_append(&out, "]}");
			}
			rp_append(&out, "\n      ]\n    }");
			i++;
		}
		rp_append(&out, "\n  ]\n}\n");
	}
	else {
		list_for_each_entry(p, &rp_registry, list) {
			unsigned int r, h, k;

			if (p == active) {
				rp_append(&out, "Active response policy version: %s\n", p->id);
				rp_append(&out, "Marker: %s: %s\n", p->marker_name,
					  p->marker_value ? p->marker_value : p->id);
				rp_append(&out, "Responses processed: %lu; responses still pinned: %lu\n",
					  HA_ATOMIC_LOAD(&p->responses),
					  HA_ATOMIC_LOAD(&p->in_flight));
				rp_append(&out, "Rules:\n");
				for (r = 0; r < p->rule_count; r++) {
					const struct rp_rule *rule = &p->rules[r];

					rp_append(&out, "  - type=%s", rule->type);
					if (rule->status_all)
						rp_append(&out, " status=*");
					for (k = 0; k < rule->range_count; k++) {
						if (rule->ranges[k].lo == rule->ranges[k].hi)
							rp_append(&out, " status=%u", rule->ranges[k].lo);
						else
							rp_append(&out, " status=%u-%u",
								  rule->ranges[k].lo, rule->ranges[k].hi);
					}
					if (rule->content_type)
						rp_append(&out, " content-type-prefix=%s", rule->content_type);
					if (rule->disposition)
						rp_append(&out, " disposition~%s", rule->disposition);
					if (rule->keep_all)
						rp_append(&out, " keep=*");
					else {
						rp_append(&out, " keep=");
						for (h = 0; h < rule->keep_count; h++)
							rp_append(&out, "%s%s", h ? "," : "", rule->keep[h]);
					}
					rp_append(&out, "\n");
				}
				rp_append(&out, "\n");
			}
		}

		rp_append(&out, "Registered response policy versions (%u):\n", count);
		if (count == 0)
			rp_append(&out, "  <none>; use 'response-policy publish <id> ...' to publish one\n");

		list_for_each_entry(p, &rp_registry, list) {
			rp_append(&out, "  %s%s id=%s marker=%s:%s rules=%u responses=%lu in_flight=%lu published=%ld\n",
				  p == active ? "*" : " ",
				  p->approved ? "approved" : "draft",
				  p->id, p->marker_name,
				  p->marker_value ? p->marker_value : p->id,
				  p->rule_count,
				  HA_ATOMIC_LOAD(&p->responses),
				  HA_ATOMIC_LOAD(&p->in_flight),
				  (long)p->created);
		}
		rp_append(&out,
			  "\nCommands:\n"
			  "  response-policy publish <id> marker <name> [value] rule <type> [status <codes>] [content-type <prefix>] [disposition <token>] keep <headers>\n"
			  "  response-policy rollback <approved-id>\n"
			  "  response-policy show [json]\n");
	}

	HA_RWLOCK_RDUNLOCK(OTHER_LOCK, &rp_registry_lock);
	return out;
}

static int rp_cmd_show(struct appctx *appctx, char **args)
{
	int json = 0;
	int i;
	char *msg;

	for (i = 0; args[i] && *args[i]; i++) {
		if (!strcmp(args[i], "json") || !strcmp(args[i], "-j") ||
		    !strcmp(args[i], "--json"))
			json = 1;
	}
	msg = rp_build_show(json);
	if (!msg)
		return cli_dynerr(appctx, strdup("Out of memory building response-policy status.\n"));
	return cli_dynmsg(appctx, LOG_INFO, msg);
}

static int rp_cmd_publish(struct appctx *appctx, char **args, int pos)
{
	struct resp_policy *candidate = NULL;
	char *err = NULL;
	char *msg = NULL;

	if (rp_parse_definition(args, pos, &candidate, &err) < 0) {
		if (!err)
			err = strdup("Invalid response-policy publication.\n");
		return cli_dynerr(appctx, err ? err : strdup("Invalid publication.\n"));
	}

	HA_RWLOCK_WRLOCK(OTHER_LOCK, &rp_registry_lock);
	if (rp_find_locked(candidate->id)) {
		char *dup_err = NULL;
		char *dup_id = strdup(candidate->id);

		HA_RWLOCK_WRUNLOCK(OTHER_LOCK, &rp_registry_lock);
		rp_policy_free(candidate);
		memprintf(&dup_err,
			  "Response policy version '%s' already exists; publication rejected and current policy remains active.\n",
			  dup_id ? dup_id : "<unknown>");
		free(dup_id);
		return cli_dynerr(appctx, dup_err);
	}

	LIST_APPEND(&rp_registry, &candidate->list);
	candidate->created = time(NULL);
	HA_ATOMIC_STORE(&rp_active, candidate);
	HA_RWLOCK_WRUNLOCK(OTHER_LOCK, &rp_registry_lock);

	memprintf(&msg,
		  "Published and activated response policy version '%s' (%u rule(s), marker %s: %s).\n"
		  "New requests and responses whose headers are committed after this point use it; already started responses keep their pinned version.\n",
		  candidate->id, candidate->rule_count, candidate->marker_name,
		  candidate->marker_value ? candidate->marker_value : candidate->id);
	return cli_dynmsg(appctx, LOG_INFO, msg);
}

static int rp_cmd_activate(struct appctx *appctx, char **args, int pos,
			   const char *verb)
{
	const char *id = args[pos];
	struct resp_policy *p;
	char *msg = NULL;

	if (!id || !*id) {
		return cli_err(appctx, "Usage: response-policy rollback <approved-version-id>\n");
	}
	if (!strcmp(id, "to") && args[pos + 1] && *args[pos + 1])
		id = args[pos + 1];

	HA_RWLOCK_WRLOCK(OTHER_LOCK, &rp_registry_lock);
	p = rp_find_locked(id);
	if (!p) {
		char *errmsg = NULL;

		HA_RWLOCK_WRUNLOCK(OTHER_LOCK, &rp_registry_lock);
		memprintf(&errmsg, "No approved response policy version '%s'; current policy remains active.\n", id);
		return cli_dynerr(appctx, errmsg);
	}
	if (!p->approved) {
		char *errmsg = NULL;

		HA_RWLOCK_WRUNLOCK(OTHER_LOCK, &rp_registry_lock);
		memprintf(&errmsg, "Response policy version '%s' is not approved; current policy remains active.\n", id);
		return cli_dynerr(appctx, errmsg);
	}
	HA_ATOMIC_STORE(&rp_active, p);
	HA_RWLOCK_WRUNLOCK(OTHER_LOCK, &rp_registry_lock);

	memprintf(&msg,
		  "%s response policy version '%s' in the original process. New responses use marker %s: %s; in-flight responses continue with their pinned version.\n",
		  verb, p->id, p->marker_name, p->marker_value ? p->marker_value : p->id);
	return cli_dynmsg(appctx, LOG_INFO, msg);
}

static int rp_cmd_approve(struct appctx *appctx, char **args, int pos)
{
	const char *id = args[pos];
	struct resp_policy *p;
	char *msg = NULL;

	if (!id || !*id)
		return cli_err(appctx, "Usage: response-policy approve <version-id>\n");

	HA_RWLOCK_WRLOCK(OTHER_LOCK, &rp_registry_lock);
	p = rp_find_locked(id);
	if (!p) {
		char *errmsg = NULL;

		HA_RWLOCK_WRUNLOCK(OTHER_LOCK, &rp_registry_lock);
		memprintf(&errmsg, "Unknown response policy version '%s'.\n", id);
		return cli_dynerr(appctx, errmsg);
	}
	p->approved = 1;
	HA_RWLOCK_WRUNLOCK(OTHER_LOCK, &rp_registry_lock);

	memprintf(&msg, "Response policy version '%s' is approved for rollback.\n", id);
	return cli_dynmsg(appctx, LOG_INFO, msg);
}

static int rp_cmd_help(struct appctx *appctx)
{
	return cli_msg(appctx, LOG_INFO,
		       "Response rewrite policy commands:\n"
		       "  show response-policy [json]\n"
		       "  response-policy show [json]\n"
		       "  response-policy publish <version-id> [marker <name> [value]]\n"
		       "      [rule <type> [status <codes>] [content-type <prefix>]\n"
		       "       [disposition <token>] keep <comma-separated-header-names> ...]\n"
		       "  response-policy rollback <approved-version-id>\n"
		       "  response-policy activate <version-id>\n"
		       "  response-policy approve <version-id>\n"
		       "Header names are case-insensitive. Status selectors accept 200,206, 200-299 or 2xx.\n"
		       "Framing headers (Content-Length, Transfer-Encoding, Connection, ...) are always preserved.\n");
}

int resp_policy_cli_parse(char **args, char *payload, struct appctx *appctx,
			  void *private)
{
	int object_idx;
	const char *cmd;
	int opt;
	int leading_show;
	char *msg = NULL;

	(void)payload;
	(void)private;

	if (!args || !args[0])
		return 0;

	leading_show = !strcmp(args[0], "show");
	if (leading_show) {
		if (args[1] &&
		    (!strcmp(args[1], "response-policy") ||
		     !strcmp(args[1], "response-policies") ||
		     !strcmp(args[1], "policy"))) {
			object_idx = 1;
		}
		else if (args[1] && !strcmp(args[1], "response") &&
			 args[2] &&
			 (!strcmp(args[2], "policy") ||
			  !strcmp(args[2], "policies"))) {
			object_idx = 2;
		}
		else {
			return cli_err(appctx,
				       "Usage: show response-policy [json]\n");
		}
	}
	else if (!strcmp(args[0], "set") && args[1] &&
		 (!strcmp(args[1], "response-policy") ||
		  !strcmp(args[1], "policy"))) {
		/* Runtime-control compatibility alias:
		 * "set response-policy publish|rollback|..."
		 */
		object_idx = 1;
	}
	else if (!strcmp(args[0], "response") && args[1] &&
		 (!strcmp(args[1], "policy") ||
		  !strcmp(args[1], "policies"))) {
		object_idx = 1;
	}
	else if (!strcmp(args[0], "response-policy") ||
		 !strcmp(args[0], "policy")) {
		object_idx = 0;
	}
	else {
		return 0;
	}

	if (leading_show) {
		/* "show response-policy [json]" has no explicit show
		 * subcommand; tokens after the object are show options.
		 */
		cmd = "show";
		opt = object_idx + 1;
	}
	else if (!args[object_idx + 1] || !*args[object_idx + 1]) {
		cmd = "show";
		opt = object_idx + 1;
	}
	else {
		cmd = args[object_idx + 1];
		opt = object_idx + 2;
	}

	if (!strcmp(cmd, "help") || !strcmp(cmd, "-h") || !strcmp(cmd, "--help"))
		return rp_cmd_help(appctx);
	if (!strcmp(cmd, "show") || !strcmp(cmd, "status") ||
	    !strcmp(cmd, "list") || !strcmp(cmd, "versions"))
		return rp_cmd_show(appctx, args + opt);
	if (!strcmp(cmd, "publish") || !strcmp(cmd, "create") ||
	    !strcmp(cmd, "declare"))
		return rp_cmd_publish(appctx, args, opt);
	if (!strcmp(cmd, "rollback") || !strcmp(cmd, "restore") ||
	    !strcmp(cmd, "revert"))
		return rp_cmd_activate(appctx, args, opt, "Rolled back to");
	if (!strcmp(cmd, "activate") || !strcmp(cmd, "switch") ||
	    !strcmp(cmd, "use"))
		return rp_cmd_activate(appctx, args, opt, "Activated");
	if (!strcmp(cmd, "approve"))
		return rp_cmd_approve(appctx, args, opt);

	return cli_dynerr(appctx,
			  memprintf(&msg,
				    "Unknown response-policy subcommand '%s'. Use 'response-policy help'.\n",
				    cmd));
}

/* Configuration compatibility entry point:
 *
 *     frontend example
 *         filter response-policy
 *
 * The actual data-plane hook is installed in the common HTTP response header
 * analyzer so the runtime policy registry works even without an explicit filter
 * directive.  Registering the filter keyword lets configurations explicitly
 * opt into the subsystem and keeps the filter framework's stream ordering and
 * diagnostics aware of it.  This filter has no per-stream callbacks because
 * the immutable policy pin is owned by the common response path.
 */
static struct flt_ops rp_filter_ops = {
	.init = NULL, /* all callbacks are intentionally NULL */
};

static int rp_filter_parse(char **args, int *cur_arg, struct proxy *px,
			   struct flt_conf *fconf, char **err, void *private)
{
	(void)px;
	(void)err;
	(void)private;

	if (!args || !args[1] || strcmp(args[1], "response-policy") != 0)
		return -1;

	*cur_arg = 2; /* consume "filter" and "response-policy" */
	fconf->id = "response-policy filter";
	fconf->ops = &rp_filter_ops;
	fconf->conf = NULL;
	return 0;
}

static struct flt_kw_list rp_filter_kws = {
	"RESPONSE-POLICY", { }, {
		{ "response-policy", rp_filter_parse, NULL },
		{ NULL, NULL, NULL },
	}
};

INITCALL1(STG_REGISTER, flt_register_keywords, &rp_filter_kws);

static struct cli_kw_list rp_cli_kws = {{ }, {
	{ { "response-policy", NULL },
	  "response-policy publish|rollback|activate|approve|show : manage online response header policies",
	  resp_policy_cli_parse, NULL, NULL, NULL, ACCESS_MASTER },
	{ { "show", "response-policy", NULL },
	  "show response-policy [json] : display active and registered response policy versions",
	  resp_policy_cli_parse, NULL, NULL, NULL, ACCESS_MASTER },
	{ { "show", "response-policies", NULL },
	  "show response-policies [json] : alias for 'show response-policy'",
	  resp_policy_cli_parse, NULL, NULL, NULL, ACCESS_MASTER },
	{ { "show", "policy", NULL },
	  "show policy [json] : display response rewrite policies",
	  resp_policy_cli_parse, NULL, NULL, NULL, ACCESS_MASTER },
	{ { "show", "response", "policy", NULL },
	  "show response policy [json] : alias for 'show response-policy'",
	  resp_policy_cli_parse, NULL, NULL, NULL, ACCESS_MASTER },
	{ { "set", "response-policy", NULL },
	  "set response-policy publish|rollback|activate|show : alias for 'response-policy ...'",
	  resp_policy_cli_parse, NULL, NULL, NULL, ACCESS_MASTER },
	{ { "set", "policy", NULL },
	  "set policy publish|rollback|show : alias for 'response-policy ...'",
	  resp_policy_cli_parse, NULL, NULL, NULL, ACCESS_MASTER },
	{ { "response", "policy", NULL },
	  "response policy publish|rollback|show : alias for 'response-policy ...'",
	  resp_policy_cli_parse, NULL, NULL, NULL, ACCESS_MASTER },
	{ { "policy", NULL },
	  "policy publish|rollback|show : alias for 'response-policy ...'",
	  resp_policy_cli_parse, NULL, NULL, NULL, ACCESS_MASTER },
	{ { }, }
}};

INITCALL1(STG_REGISTER, cli_register_kw, &rp_cli_kws);
