---
paths: ["apps/api/**", "packages/sdk/**", "packages/agents/**", "packages/domain/**"]
---
# Backend rules
- Every route declares an OpenAPI schema; `make openapi` regenerates docs/openapi.json and the API tests validate bodies against it.
- Mutations require Idempotency-Key (same key + same body replays; different body is 409). Consequential actions write the audit log.
- Tenant data goes through withTenant(); never query a tenant table outside it.
- Agent outputs are validated against the contract before persistence; the router never sends raw events to the opus tier.
- Run `npx vitest run apps/api` against the throwaway Postgres (docker compose --profile test) before returning.
