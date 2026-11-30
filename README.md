# SecureContext Protocol (SCP)

SCP is middleware that lets AI agents access Gmail and Outlook on a user's behalf through scoped OAuth 2.0 grants instead of raw credentials. The user signs in once through SCP and approves a fixed set of read-only scopes; SCP stores the resulting tokens under a session ID. The agent only holds that session ID and asks SCP for a scoped access token when it needs to read the user's mail, calendar or profile. Providers are pluggable, and a Python SDK includes adapters for several agent frameworks. Every token event is audit-logged, and sessions expire.

Built in August–September 2025 as a competition submission, using a spec-driven workflow: requirements, design and task specs were written before the code. It runs locally or in Docker.

## How it works

1. The user opens the web UI (or an agent calls `POST /api/agent/auth` to get an authorization URL) and picks a provider.
2. `GET /oauth/<provider>/authorize` generates a random `state` value, stores it in the Flask session, and redirects to Google or Microsoft with the scopes from `providers.json`.
3. On `GET /oauth/<provider>/callback`, SCP checks `state`, exchanges the code for tokens, stores them in memory under a new UUID session ID, and shows that ID to the user.
4. The agent calls `GET /api/tokens/<session_id>` (directly or through the Python SDK) and uses the access token against Gmail, Google Calendar or Microsoft Graph.
5. A background thread removes expired sessions every 5 minutes. Agents running long workflows can extend a session with `POST /api/sessions/<session_id>/extend`.

```mermaid
flowchart LR
    U[User browser] -->|consent| P[OAuth provider<br/>Google / Microsoft]
    U -->|start flow| S[SCP auth proxy<br/>Flask]
    P -->|code| S
    S -->|session ID| U
    A[Agent + scp_sdk] -->|session ID| S
    S -->|scoped access token| A
    A -->|API calls| G[Gmail / Calendar / Graph]
    S --> L[Audit log, webhooks]
```

Default scopes (from `providers.json`):

- Google: `profile`, `email`, `gmail.readonly`, `calendar.readonly`
- Microsoft: `User.Read`, `Mail.Read`, `Calendars.Read`

Other endpoints cover provider discovery (`/api/providers`, `/api/health`, `/api/version`), session listing and cleanup, per-session audit trails (`/api/audit/<session_id>`), workflow templates, an agent registry ("marketplace"), and WebSocket data streams via Flask-SocketIO.

## Design decisions

- **Agents get a session ID, not credentials.** The user authenticates with the provider directly; SCP never sees a password. Access is limited to the scopes in `providers.json`, which are read-only by default, and can be cut off by letting the session expire.
- **Tokens are kept in memory only.** Nothing is written to disk, and a restart clears all sessions. Storage is capped at 1,000 sessions; when full, expired sessions are removed first, then the oldest. The trade-off is that sessions do not survive restarts and are not shared across processes.
- **Providers are pluggable.** Each provider subclasses `BaseProvider` (authorization URL, token exchange, refresh, user info, scope validation) and is declared in `providers.json`, with secrets referenced as `env:VAR_NAME`. A new class is registered with `ProviderManager.register_provider_class`, and the manager then creates the `/oauth/<name>/authorize` and `/oauth/<name>/callback` routes for it, so the Flask routes themselves do not change. `tests/provider_test_template.py` and `docs/provider_implementation_example.md` show the pattern.
- **Framework adapters stay optional.** `scp_sdk` has adapters for LangChain (`SCPTool`, `SCPChain`), CrewAI (`SCPCrewTool`), AutoGen (`SCPAutoGenTool`) and a generic agent interface. Each adapter imports its framework inside a `try` block, so the SDK works without any of them installed.
- **Every token event is recorded.** Creation, retrieval, expiry, data access and OAuth start/finish/failure are written to an audit log with session, provider, agent ID and client IP. Optional webhooks send the same events, signed with HMAC-SHA256.

## Running it locally

Use Python 3.11 (the version the Dockerfile uses).

1. Create OAuth clients:
   - Google Cloud Console: OAuth client ID (web application), with the Gmail and Calendar APIs enabled.
   - Azure Portal: app registration.
   - Redirect URIs must match `SCP_BASE_URL`, which defaults to `http://127.0.0.1:5000`: `http://127.0.0.1:5000/oauth/google/callback` and `http://127.0.0.1:5000/oauth/microsoft/callback`.

2. Install and configure:

   ```bash
   python3.11 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   cp .env.example .env    # then fill in the values
   ```

   Required: `FLASK_SECRET_KEY`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET` (the app refuses to start if a provider enabled in `providers.json` has no credentials).
   Optional: `FLASK_DEBUG`, `FLASK_HOST`, `FLASK_PORT`, `SESSION_COOKIE_SECURE`, `SCP_BASE_URL`, `SCP_CALLBACK_URL_OVERRIDE`, `SCP_ENVIRONMENT`, and the `SCP_WEBHOOK_*` / `SCP_ENABLE_WEBHOOKS` settings.

3. Run:

   ```bash
   python run.py
   ```

   Open http://127.0.0.1:5000, connect an account, and copy the session ID. Then:

   ```bash
   curl http://127.0.0.1:5000/api/tokens/<session_id>
   ```

   or from Python:

   ```python
   import requests
   from scp_sdk import SCPClient

   client = SCPClient(base_url="http://127.0.0.1:5000")
   tokens = client.get_tokens(session_id)
   headers = {"Authorization": f"Bearer {tokens['access_token']}"}
   msgs = requests.get(
       "https://gmail.googleapis.com/gmail/v1/users/me/messages",
       headers=headers, params={"maxResults": 5},
   ).json()
   ```

   `dev/utils/verify_tokens.py <session_id>` checks a session from the command line. More agent examples are in `examples/agent_workflows/`.

### Docker

```bash
cp docker/.env.example docker/.env    # fill in values
docker compose -f docker/docker-compose.yml up --build
```

For plain HTTP on localhost, set `SESSION_COOKIE_SECURE=false` and `SCP_BASE_URL=http://localhost:5000` in `docker/.env`, and register that callback URL with the providers. Optional `redis` and `nginx` services are behind compose profiles.

### Tests

```bash
FLASK_SECRET_KEY=x GOOGLE_CLIENT_ID=x GOOGLE_CLIENT_SECRET=x \
MICROSOFT_CLIENT_ID=x MICROSOFT_CLIENT_SECRET=x python -m pytest tests/
```

Additional scripted checks (security, performance, UI) are in `dev/tests/`.

## Project structure

```
authentication_proxy/
  app.py                  Flask app, token storage, API routes, cleanup thread
  config.py               env + providers.json loading, callback URLs
  providers/              BaseProvider, Google, Microsoft, ProviderManager (route registration)
  audit_logger.py         in-memory audit events
  webhooks.py             signed webhook delivery with retries
  streaming.py, data_streaming.py   Socket.IO streams for Gmail/Calendar/Outlook
  marketplace.py, workflow_templates.py, session_pool.py   agent registry, templates, concurrent sessions
  templates/              web UI
scp_sdk/                  Python client, data access, session manager, workflow helpers
  integrations/           LangChain, CrewAI, AutoGen, generic adapters
providers.json            provider definitions and scopes
tests/                    pytest suite
dev/                      extra test scripts and setup/verification utilities
docker/, k8s/             container and Kubernetes manifests
```

## Next steps

- Add caller authentication (API keys or signed agent identities) on the `/api/*` routes.
- Let SCP make provider calls itself and return only the requested data to the agent.
- Add write scopes (send mail, create events) with matching SDK methods, and automatic token refresh.
- Move session storage to a shared store such as Redis so several instances can serve the same sessions.

## License

MIT, see [LICENSE](LICENSE).
