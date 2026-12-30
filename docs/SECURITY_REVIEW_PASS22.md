# Security review pass 22 — frontend CSP + deploy-script residuals

Scope: `web/index.html`, new `web/style.css`, `tools/web_config.test.mjs`,
`script/Deploy.s.sol`, new `test/DeployGuards.t.sol`. Date: 2026-12-30.
No contract code changed.

## Frontend: no CSP at all

`index.html` shipped without any Content-Security-Policy. Rendering
was already safe (`textContent` only for attacker-controlled token
names, pass 14/15), but nothing bounded the blast radius of a future
rendering bug. Now:

- CSP meta: `default-src 'none'; script-src 'self'; style-src 'self';
  connect-src 'self' https:; img-src 'self'; base-uri 'none';
  form-action 'none'`. Inline `<style>` moved to `web/style.css` so
  no `'unsafe-inline'` is needed anywhere.
- `connect-src` allows `https:` because `permitApiBase` may be a
  cross-origin https API; tighten to `'self'` once the API is served
  same-origin behind the reverse proxy (noted in the HTML comment).
- `frame-ancestors` cannot be set via meta — the hosting proxy must
  send it plus `X-Content-Type-Options: nosniff` as real headers.
  Still a hosting-time duty, now documented where the page is edited.
- `<meta name="referrer" content="no-referrer">`; all inputs get
  `autocomplete="off"` so a browser-filled value the user did not
  type cannot become a transaction target.
- `permitApiBase` pin tightened in tests: empty or an https origin
  only — no credentials, path, query, hash, or trailing slash
  (`app.mjs` concatenates `${base}/permits`).

## Deploy script residuals

Every finding reproduced by inspection of the pre-fix script (guards
absent), then covered by `test/DeployGuards.t.sol` (one sequential
test: `vm.setEnv` mutates process env, parallel cases race).

1. **Public test authority hash accepted on mainnet.** Only a comment
   said "never the test fixture hash on a real deployment"; the
   script would happily pin `0x487c…cc3bf` on chain 56, and since the
   test seed is public, anyone could sign mainnet launch permits.
   Chain 56 now refuses that hash outright.
2. **Non-binary flags silently read as unset.** `DEPLOY_FULL_STACK=true`
   (or `2`) deployed the permit trio only, leaving the consumer
   unwired while the operator believed the full stack shipped.
   `ALLOW_MAINNET` / `DEPLOY_FULL_STACK` must now be exactly `0`/`1`
   when set.
3. **Mainnet economics unpinned.** Any in-range values shipped
   immutably; only a creator-share deviation was even logged. Chain
   56 full-stack now requires exactly CC's parameters (5 BNB virtual
   reserve, 16 BNB graduation, 8500 bps for sale, 7000 bps creator
   share). Non-mainnet deviations log a loud warning instead, so
   testnet experiments stay possible.
4. **Swapped Pancake/WBNB undetectable.** Both are contracts, so the
   code-length checks passed either way and the immutable wiring
   would only fail at first launch. Mainnet now probes interfaces
   pre-broadcast: the factory must answer `getPair`, WBNB must report
   symbol `WBNB` / 18 decimals; the two addresses must also differ.
   Probes are mainnet-only so anvil mocks and testnet variants stay
   legitimate.

Not pinned, deliberately: the mainnet platform address (CC's value
lives in PLAN.md, not yet cleared for the public repo) — the operator
must still eyeball `PLATFORM_ADDRESS` / `LP_RECIPIENT` in the deploy
log before broadcasting.

## Tests

Off-chain suite **146/146 PASS** (was 145; +1 CSP case, permitApiBase
assertions tightened). `forge test` **113/113 PASS** (was 112; +1
deploy-guards case covering all four reverts pre-broadcast).
`node --check web/app.mjs`; local anvil smoke passed unchanged.

## Not done

Hosting choice (VPS/domain, proxy rate limits + security headers,
snapshot target) and the production key ceremony remain CC
decisions; no process running anywhere, page not yet live-wallet
tested, no token issued, no money spent, nothing deployed to mainnet.
