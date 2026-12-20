# Acuens / tls

[English](README.md)

纯 C99 从零实现的密码学、X.509 与 TLS 1.3 底座：不依赖 OpenSSL、BoringSSL、Mbed TLS、SChannel 或
WinHTTP，没有任何第三方代码，连 libm 都不用，也不碰 Socket。一个静态库（`libacuens_tls.a`）、一个头文件
（`include/acuens_tls.h`，只包含 `<stddef.h>` 与 `<stdint.h>`）、一个命令行工具（`acuens-tls`，约
150 KB），同一套源码还能编出约 107 KB、零导入的 wasm32 模块。TLS 采用 Sans-I/O 设计：密文由调用方搬进搬
出，同一个内核可服务事件循环、多线程、WebAssembly 宿主与普通阻塞回调。

* **后量子优先**：首个密钥共享为 X25519MLKEM768（RFC 10024：ML-KEM-768 在前、X25519 在后；客户端
  1,216 字节、服务端 1,120 字节、组合密钥 64 字节），其后是 X25519 与 secp256r1，双向支持
  HelloRetryRequest。ML-KEM-768（FIPS 203）通过 NIST ACVP 官方向量（含隐式拒绝与两项输入校验），并与
  OpenSSL 3.5+ 真实互通。
* **Level-0 原语**：SHA-256/384/512、SHA3-256/512、SHAKE128/256、HMAC、HKDF（含 TLS 1.3
  Expand-Label）、PBKDF2-HMAC-SHA256；AES-128/256-GCM（位切片 AES 无查表，恒定时间 GHASH）与
  ChaCha20-Poly1305（先验标签再解密）；X25519、P-256 ECDH、Ed25519（严格：规范编码、S < L）、
  ECDSA P-256 / P-384（RFC 6979 确定性随机数）、RSA-PSS 与 RSA PKCS #1 v1.5 验签（2048–4096 位）。
  秘密比较一律 `atls_ct_eq`，释放前及所有错误路径上 `atls_wipe` 清零；秘密路径无秘密分支、无秘密下标访存
  （P-256 密钥与 RFC 6979 随机数按标准做拒绝采样重试除外）。原语自查长度上限：`atls_aead_seal` /
  `atls_chacha20` 超出 GCM 或 ChaCha20 的上限时返回 `ATLS_ERR_LIMIT`，且不碰任何缓冲区。
* **严格 X.509**：DER 仅接受最短长度（拒绝不定长、前导零、尾随字节，嵌套深度受限），PEM 支持
  `cacert.pem` 这类多证书包；v3 扩展（基本约束、密钥用途、扩展密钥用途、主题备用名、密钥标识、名称约束；
  未知关键扩展一律拒绝）；中间证书可乱序传入，限深限次构链；有效期按显式时间校验（WebAssembly 无时钟）；
  RFC 6125 主机名（仅最左整段一个通配符）与 IPv4 / IPv6 地址。拒绝 SHA-1、MD5 与小于 2048 位的 RSA。
  按需加载系统根证书：Windows “ROOT” 证书库（仅在此时动态加载 crypt32.dll）、Linux 常见证书包、macOS
  `/etc/ssl/cert.pem`。
* **TLS 1.3（RFC 8446）客户端与服务端**：只讲 TLS 1.3（降级以 protocol_version 告警终止），三大套件
  TLS_AES_128_GCM_SHA256、TLS_AES_256_GCM_SHA384、TLS_CHACHA20_POLY1305_SHA256；SNI、ALPN、
  ECDSA / RSA-PSS / Ed25519 签名、客户端证书、双向 KeyUpdate、NewSessionTicket 保存、close_notify 与告警；
  记录明文上限 16,384 字节、输入缓冲两条记录、序列号永不回绕。与 RFC 8448 迹线逐字节比对，并与 OpenSSL
  `s_server` / `s_client` 双向真实握手对拍（`test/openssl_parity.py`）。

## 用法

```sh
./build.sh build                                   # build/acuens-tls 与 build/libacuens_tls.a
acuens-tls hash sha256 file.iso
acuens-tls keygen mlkem768
acuens-tls inspect-cert cacert.pem
acuens-tls verify-cert chain.pem --ca roots.pem --host example.com
acuens-tls loopback --group x25519mlkem768 --cipher chacha20 --hrr --key-update --bytes 100000000
acuens-tls --selftest
acuens-tls --bench
```

除 `--help` 与 `--version` 外所有命令都接受 `--json`（`"schema": "acuens-tls/1"`，单个对象，错误也是）；
退出码 0 成功、1 错误、2 参数错误。选项、字段与 C API 用法见
[`skills/acuens-tls/SKILL.md`](skills/acuens-tls/SKILL.md)，内部结构见
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

## 在 C 中使用

```c
atls_trust *roots; atls_trust_new(&roots); atls_trust_load_system(roots, NULL);
atls_config cfg; atls_config_init(&cfg); cfg.trust = roots;
atls_conn *c; atls_conn_new_client(&c, &cfg, "example.com");
for (;;) {                       /* Socket 与事件循环归你：acuens/tls 只看字节 */
    int rc = atls_handshake_step(c);
    if (rc == ATLS_OK) break;
    if (rc == ATLS_WANT_WRITE) { /* atls_drain_cipher -> send */ }
    else if (rc == ATLS_WANT_READ) { /* recv -> atls_feed_cipher */ }
    else { /* rc < 0：atls_strerror(rc)、atls_conn_error(c) */ break; }
}
```

链接 `libacuens_tls.a`（Windows 另加 `-lbcrypt`；Linux 只需 libc）。WebAssembly：`./build.sh wasm`
编出的模块零导入；缓冲区用 `atls_alloc` 分配（`atls_free` 释放），并用 `atls_rng_seed` 为内置 DRBG 播种一次
（至少 32 字节，例如浏览器的 `crypto.getRandomValues`）。C 宿主也可以改用 `atls_set_rng` 注入回调。

## 构建与校验

`./build.sh` 依次构建、测试（FIPS / NIST / RFC 官方已知答案、负例、内存 TLS、逐点分配失败注入、全部解析器
变异模糊测试、CLI 契约，装有 `openssl` 时跨实现互通对拍）、基准与审计（体积、导入表、符号、源码、工作流、
隐私、ARM64、wasm32）。支持 GCC 或 Clang，Linux、macOS 或 Windows（MSYS2 MinGW-w64）。MIT 许可。
