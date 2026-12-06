# laravel-go-betterauth

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-betterauth.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-betterauth)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-lockout Better Auth migration & compatibility for Laravel for Go: byte-exact Node scrypt + lazy bcrypt upgrade, signed session cookies, and JSON importer.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-betterauth
```

## Key Features

- Byte-exact Node.js-verified Better Auth `scrypt` (`N=16384, r=16, p=1, dkLen=64`, NFKC) verification with lazy bcrypt upgrade.
- HMAC-SHA256 signed `session_token` cookie codec compatible with `__Secure-<prefix>.session_token` and `<prefix>.session_token`.
- Better Auth API key hash compatibility and lenient Prisma/Better Auth JSON export importer.
- Zero-downtime migration path so existing Better Auth users stay signed in after switching to Go.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-betterauth"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			betterauth.New(),
		},
	}
}

// Retrieve inside any handler:
// ba := betterauth.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
