# sentinel-worker

Python worker that simulates live Sentinel activity against Forge API.

It periodically:

- creates a finding
- resolves a finding
- changes a finding severity
- registers an asset
- updates an asset security status
- records a security event

```bash
docker compose up -d --build
```

The worker expects `forge-api` and `forge-db` to already be running on the `forge-network` Docker network.
