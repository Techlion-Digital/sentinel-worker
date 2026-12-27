# sentinel-worker

Python worker that simulates live Sentinel activity against Forge API.

It periodically:

- creates a finding
- resolves a finding
- changes a finding severity
- registers an asset
- updates an asset security status
- records a security event

The worker calls the domain endpoints:

- `GET/POST/PATCH /api/sentinel/v1/findings`
- `GET/POST/PATCH /api/sentinel/v1/assets`
- `POST /api/sentinel/v1/events`

Dashboard metrics stay under `/api/sentinel/v1/vulnerabilities`.

```bash
docker compose up -d --build
```

The worker expects `forge-api` and `forge-db` to already be running on the `forge-network` Docker network.
