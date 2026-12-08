/*
 * include/haproxy/resp_policy.h
 *
 * Online, atomic response-header retention policies and external processing
 * markers for HAProxy.
 *
 * A policy version is immutable after publication.  The active version is a
 * single atomic pointer.  Every HTTP response pins the version selected when
 * its response headers are processed; later publications or rollbacks only
 * affect subsequent responses.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation, version 2.1
 * exclusively.
 */

#ifndef _HAPROXY_RESP_POLICY_H
#define _HAPROXY_RESP_POLICY_H

struct appctx;
struct http_msg;
struct stream;

/* Apply the currently active policy to a final HTTP response header block.
 * This is called from the common HTTP response header analyzer.  It never
 * returns an error to the stream: policy management failures must not turn
 * legitimate traffic into HAProxy errors.
 */
void resp_policy_apply_response(struct stream *s, struct http_msg *msg,
				short status);

/* Release the per-stream pin recorded by resp_policy_apply_response(). */
void resp_policy_stream_free(struct stream *s);

/* CLI parser for all "response-policy ...", "show response-policy ..." and
 * compatibility aliases registered by src/resp_policy.c.
 */
int resp_policy_cli_parse(char **args, char *payload, struct appctx *appctx,
			  void *private);

#endif /* _HAPROXY_RESP_POLICY_H */
