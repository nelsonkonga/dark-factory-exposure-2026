# Exposure Stage 1

Build and start the HTTP service from the repository root:

```sh
docker build -t exposure-stage-1 ./stage-1
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage-1
```

The service becomes ready when `GET /health` returns `200`. The SQLite database is
stored in `/data` so its state survives a container restart when using the volume.
