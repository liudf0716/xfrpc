# xfrpc

`xfrpc` is a minimal C `frp` client for flash/RAM-constrained OpenWrt routers; upstream KCP, VirtualNet, admin/metrics HTTP servers, template/YAML/JSON configs, and outbound `proxyURL` dialing are intentional non-goals.

## Build & Test

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DENABLE_QUIC=ON -DBUILD_TESTING=ON
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure
./build/xfrpc verify -c xfrpc_full.toml
```

## License

GPL-3.0-only — see [LICENSE](LICENSE).
