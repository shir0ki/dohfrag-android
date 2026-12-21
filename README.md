# DohFrag

一款基于 **Kotlin (Jetpack Compose Material 3) + Rust (`smoltcp + tokio`)** 的轻量级 Android 本地 VPN 工具，专注于 **统一 DoH (DNS over HTTPS)** 与 **域名分类 SNI 网络分片**。

## 核心特性

- **Rust 原生双栈内核 (`libdohfrag_core.so`, ~2.1 MB)**：
  - 基于 `netstack-smoltcp` + `tokio` 多线程异步运行时，完整支持 **IPv4 / IPv6 双栈**、320 KiB TCP 窗口、SACK、乱序重组与高并发转发；
  - 内置 512 并发上限、90s 空闲连接回收（FCM 5228 端口 600s 保活）与 60s QUIC (UDP 443 / HTTP/3) 长连接转发。
- **统一 DoH (RFC 8484)**：
  - 拦截所有 IPv4 / IPv6 UDP 53 查询，通过 Rust `reqwest` HTTP/2 连接池统一转发至自定义 DoH（兼容标准 RFC 8484 DoH 及自建 ECH 网关）；
  - 内置 600 秒内存缓存与同域并发去重。
- **半墙域名分类与特调分片**：
  - 内置 GitHub & 开发者、Steam & 游戏（自动排除下载 CDN）、维基百科全系（12 域）、非 CF 补盲 & 社区、CF / 创意社区等分类；
  - 支持每个分类独立开关与实时热调（TCP SNI 精准切割 / TLS Record 层分片、分片大小、间隔延迟），并自动直通国内大厂及 Apple / Steam / Windows 下载 CDN。
- **VPN 自动避让与恢复（类似 AdGuard）**：
  - 当其他 VPN 应用接管系统 VPN 时自动释放隧道进入避让待命状态，对方关闭后自动恢复，不互相抢占。

## 编译方式

### 1. 编译 Rust 原生核心 (`arm64-v8a`)
```bash
cd rust-core
rustup target add aarch64-linux-android
cargo build --release --target aarch64-linux-android
cp target/aarch64-linux-android/release/libdohfrag_core.so ../app/src/main/jniLibs/arm64-v8a/
```

### 2. 运行单元测试并编译 APK
```bash
./gradlew testDebugUnitTest assembleDebug
```
生成的 APK 位于 `app/build/outputs/apk/debug/app-debug.apk`。
