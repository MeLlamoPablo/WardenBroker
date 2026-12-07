# Notes for agents

## Deploying

Don't run `npm run deploy` or `wrangler deploy` from this repo to ship a change,
unless the user explicitly asks to deploy from here in this conversation.

The maintainer's own instance (the `wardenbroker` Worker) is deployed from a
separate infrastructure repo (`../personal-infra`, script
`wardenbroker/deploy.sh`, run by `tofu apply`). That script deploys a pinned
commit of this repo with its own wrangler config, replacing `wrangler.jsonc`.
Deploying from here instead:

- uses `wrangler.jsonc` as is: the wrong `BW_SERVER`, no
  `global_fetch_strictly_public` flag (the Worker then can't reach a
  NodeWarden server on the same account: error 1042), and preview URLs on;
- ships code that the infra repo doesn't know about, so it can't detect it;
- skips the infra script's check, which stops before deploying a changed
  Durable Object binding or migration.

To ship a change: commit and push it here, then in the infra repo bump
`COMMIT` in `wardenbroker/deploy.sh` and run `tofu apply`. If the change adds a
Durable Object migration or binding, also update the `expected` block in that
script after reviewing the migration.

For testing, use `npm run dev` (local `wrangler dev`) or `npm test`, not a
deploy.

`wrangler.jsonc` and the README's deploy steps are for other people deploying
their own instance. Keep them working, but they don't describe the maintainer's
deployment.
