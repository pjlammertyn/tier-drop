## Summary
<!-- What does this PR change and why? -->

## Security Note
<!-- Relevant for changes to rate limiting, CORS/origin checks, proxy headers, CSP, SSE handling, or client encryption -->
- Not applicable / Threat note:

## Checklist
- [ ] `gofmt -s -l .` clean
- [ ] `go vet ./...`, `staticcheck ./...`, `gosec ./...`, and `govulncheck ./...` clean
- [ ] Tests pass under `-race` (`go test -race ./...`)
- [ ] `node --check public/app.js` clean (if frontend changed)
- [ ] Container builds cleanly (`Dockerfile`)
