# 📊 PWT Performance & Token Size Benchmarks

Tested on **Apple M1 Pro (arm64)**

---

## 🔐 Token Size Comparison

| Algorithm     | Token Size (bytes) | Relative Size             |
|---------------|---------------------|-----------------------------|
| **PWT-HS256** | **139**             | 🏆 ~32% smaller than JWT     |
| **PWT-Ed25519** | 182               | Smaller than JWT            |
| **JWT-HS256** | 203                 | 1.46× larger than PWT-HS256 |
| **PWT-RS256** | 779                 | Large (due to RSA signature) |

> ✅ **PWT tokens are significantly smaller**, especially with symmetric algorithms like HS256.

---

## ⚡ Performance Benchmarks

| Algorithm     | Parse Time (ns/op) | Memory (B/op) | Allocs/op | Tokens/sec   | Notes                         |
|---------------|---------------------|---------------|-----------|--------------|-------------------------------|
| **PWT-HS256** | **1,440 ns/op**     | 1,688         | 31        | **~780k**     | 🏆 Fastest and most efficient |
| **JWT-HS256** | 2,988 ns/op         | 2,760         | 59        | ~382k        | Legacy baseline               |
| **PWT-Ed25519** | 52,242 ns/op      | 1,192         | 24        | ~22k         | Secure but slower             |
| **PWT-RS256** | 153,677 ns/op       | 64,338        | 126       | ~7.5k        | Very slow due to RSA overhead |

> 🔍 **PWT-HS256 is over 2× faster than JWT-HS256** with fewer allocations and less memory usage.

---

## 🧠 Recommendations

- ✅ **Best for performance**: `PWT-HS256`
- 🔐 **Best for cryptographic assurance**: `PWT-Ed25519`
- 🧱 **For legacy RSA support**: `PWT-RS256` (expect slower performance)

---

## 📎 Conclusion

**PWT** dramatically reduces both **token size** and **parsing overhead**, while maintaining compatibility with JWT signing methods. If your application needs performance and compact tokens, switching to PWT is a clear win.

