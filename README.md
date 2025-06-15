# PWT — Protobuf Web Token

**PWT** (Protobuf Web Token) is a Go library that stores JWT-style claims in Protocol Buffers.
Tokens use the signing algorithms from `github.com/golang-jwt/jwt/v5` and the API mirrors JWT.
This approach yields smaller tokens and faster parsing. Custom data lives in a protobuf `Struct`.
The `TokenBody` type also implements `jwt.Claims` for easy validation.

---

## ⚡ Benchmark

Tested on **Apple M1 Pro** (arm64):

| Metric               | `pwt.Parse`         | `jwt.Parse` (standard) | Improvement      |
|----------------------|---------------------|--------------------------|------------------|
| **Ops/sec**          | 859,675             | 404,224                  | 🏆 2.13× faster   |
| **Time (ns/op)**     | 1,365               | 2,975                    | 🏆 ~54% faster    |
| **Memory (B/op)**    | 1,752               | 2,760                    | 🏆 ~37% smaller   |
| **Allocs (per op)**  | 32                  | 59                       | 🏆 ~46% fewer     |

✅ **PWT outperforms standard JWT parsing in every metric — speed, memory, and allocation count.**

---

## Why PWT?

- ✅ **Smaller tokens** via protobuf serialization
- 🚀 **Faster parse + verify** routines
- 🔒 Uses JWT's mature signing algorithms under the hood
- 🔁 Easy to migrate: drop-in compatible with `jwt.Claims`,
   supports custom fields via `google.protobuf.Struct`
- 🧠 Smart detection between PWT and JWT tokens

---

## Installation

```bash
go get github.com/mobinova/pwt
```


## 🔁 Migrating from JWT

PWT is designed to be a **drop-in replacement** for `github.com/golang-jwt/jwt/v5`.

### Standard Claims

PWT maps 1:1 with standard JWT claims:

| JWT Claim | PWT Field       |
|-----------|------------------|
| `iss`     | `Iss`            |
| `sub`     | `Sub`            |
| `aud`     | `Aud`            |
| `exp`     | `Exp` (int64)    |
| `nbf`     | `Nbf` (int64)    |
| `iat`     | `Iat` (int64)    |
| `jti`     | `Jti`            |

### Custom Claims

JWT's custom claims (i.e., `MapClaims`) should be migrated to the `CustomFields` field of PWT:

```go
CustomFields: &structpb.Struct{
    Fields: map[string]*structpb.Value{
        "your_key": structpb.NewStringValue("your_value"),
    },
}
```


### Example Migration

```go
// JWT
jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
    "sub": "123",
    "role": "admin",
})

// PWT
pwt.NewWithClaims(jwt.SigningMethodHS256, &pwt.TokenBody{
    Sub: "123",
    CustomFields: &structpb.Struct{
        Fields: map[string]*structpb.Value{
            "role": structpb.NewStringValue("admin"),
        },
    },
})

```

## Building Libraries in Other Languages

See [LIBRARY_GUIDE.md](LIBRARY_GUIDE.md) for how to generate bindings.
It also covers security notes for libraries outside Go.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on setting up your environment and submitting changes.

## License

This project is licensed under the [MIT License](LICENSE).
