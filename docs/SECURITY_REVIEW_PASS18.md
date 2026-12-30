# Security review pass 18 — /tokens pagination + HTTP queue/disconnect edges

Scope: `tools/permit_api.mjs` (`GET /tokens`, paged-GET parameter
parsing), `tools/frontend_core.mjs` + `web/app.mjs` (token-list
paging), `tools/permit_http_server.mjs` (issuance queue, disconnects),
`tools/reader_daemon.mjs` (`getLaunched` cost).
Date: 2026-12-30. No contract code changed. Findings 1–3 were
reproduced against the pre-fix code before fixing; 4–5 are from
reading the adapter/reader with the pagination change in hand.

## Findings fixed

1. **`GET /tokens` serialized the whole launched index per request**
   (deferred in pass 17 as a contract change; done now). Reproduced:
   `?limit=2` against a 6,000-entry index returned all 6,000. The
   endpoint is now paged like the public log — `?after=<n>&limit=<n>`,
   default 500, max 1000, with `count` + `nextAfter` — and validates
   only the served page (validating the whole index per request was
   the O(n) amplifier pagination exists to remove; the full index is
   still validated where it is built and where the name screen reads
   it, and a malformed entry 503s the page containing it).
2. **Token name/symbol length was unchecked server-side.** A
   100,000-char name in the index was served verbatim (reproduced);
   the 256/64 caps now apply in the API as they do in the index
   builder and the frontend decoder.
3. **Duplicate page parameters silently took the first value.**
   `GET /permits/log?after=0&after=999` answered 200 for `after=0`
   (reproduced) — a last-wins proxy/audit layer would read a
   different page than the handler served. Both paged GETs now share
   one parser that rejects repeated `after`/`limit` with 400.
4. **The issuance queue was unbounded, and a queued disconnect still
   issued.** A flood of valid POSTs accumulated parsed bodies behind
   one slow persist, each eventually burning signer work; a client
   that disconnected while queued still got a permit issued (nonce
   and rate-limit slot burned for a signature nobody receives). The
   queue is now bounded (`maxQueuedPermits`, default 64 pending,
   429 `rate_limited` past it) and a request whose response socket
   is gone at dequeue time is skipped. Disconnect *during* issuance
   cannot be undone — the log entry stands, the signature is simply
   never delivered. A client vanishing mid-body also no longer
   leaves dispatch hanging until `requestTimeout` (`close` settles
   the body read).
5. **`getLaunched()` rebuilt the whole index on every call** (sort +
   validate, O(n log n)) — every `GET /tokens` page and every
   `POST /permits`. The reader now caches the frozen index keyed by
   state identity (state is replaced wholesale per successful poll
   and never mutated in place, `alertedKeys` aside, which the index
   does not read).

## Frontend paging

`decodeTokenListResponse` now decodes one page and requires
`count`/`nextAfter` to agree exactly with the requested
`after`/`limit` — no looping cursor, no short non-final page hiding
entries, no page larger than asked. New `collectTokenPages` walks
the cursor, rejects a count that changes mid-walk (offsets would no
longer mean the same entries) and duplicates across pages, and
reports truncation past the 5,000-entry render cap explicitly; the
page shows "Showing first N of M" instead of silently hiding the
tail.

## Assessed, no change

- Offset paging over a growing index: entries are append-only and
  sorted by (blockNumber, logIndex), so offsets are stable; the
  count-change rejection covers a reorg shrinking the index mid-walk.
- `getConsumed()` still copies the set per call (callers may hold
  it); the copy is linear with a small constant, unlike the index
  rebuild in finding 5.
- Per-IP rate limiting still belongs to the reverse proxy; the queue
  bound is a memory/work bound, not a fairness mechanism.

## Tests

3 new cases (tokens paging + duplicate params + oversized name,
`collectTokenPages` walk/drift/duplicates/truncation, queue bound +
queued disconnect) plus a cache-identity assertion in the reader
suite. Off-chain suite **129/129 PASS** (was 126); `node --check
web/app.mjs`; local anvil smoke passed unchanged. No contract code
changed, forge results stand (112/112).
