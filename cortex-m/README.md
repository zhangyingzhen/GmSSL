# GmSSL Cortex-M4 固件验签与 SM4

这是从 GmSSL **3.3.0-dev.1183** 提取通用 C 源码的自行移植，目标为 STM32F4 / Cortex-M4 裸机、Thumb-2。fork 的 `cortex-m` 起始提交与 `upstream/master` 的源码基线均为 `24ae482701a7b124826c382fffc55c19f76d475d`。移植集中在本目录，测试可以从基线重新取得原版查表实现。[fork](https://github.com/zhangyingzhen/GmSSL/tree/cortex-m) · [GmSSL 上游基线](https://github.com/guanzhi/GmSSL/tree/24ae482701a7b124826c382fffc55c19f76d475d)

## 接入 Bootloader

1. 固件验签编译 `src/sm3.c`、`src/sm2_z256.c`、`src/sm2_sign.c`、`src/firmware_verify.c`，将本目录的 `include/` 加入头文件搜索路径。使用 STM32 工程现有的 `memcpy` 和 `memset`，或在独立裸机工程使用 `example/memory.c` 的字节循环实现。
2. 从可信配置读取各仪器自己的 SM2 ID 原始字节和长度，并在签名端设置相同的 ID。接口允许显式传入空 ID，要求 ID 指针有效，长度上限为 8191 字节，对应 16 位 `ENTLA` 的可表示范围。字符串 ID 的长度不计结尾的 NUL。
3. Bootloader 校验 App 在 Flash 中的起始地址和长度，确保验签期间 App 与验签参数保持稳定，然后传入期望的 `SM3(App)`、可信公钥、仪器 ID 和签名。公钥使用大端 64 字节 `X || Y`，签名使用大端 64 字节 `r || s`。调用方负责检查外部输入的长度和格式。

```c
#include <gmssl/cortex_m_verify.h>

int verified = gmssl_firmware_verify(app, app_len, expected_digest,
    trusted_public_key, instrument_id, instrument_id_len, raw_signature);
```

`gmssl_firmware_verify` 先比对 `SM3(App)`，再用 `e = SM3(ZA || App)` 验证同一段原始 App 字节。两项均通过时返回 1，否则返回 0。签名端应对 **原始 App 文件** 做 SM2 签名。OpenSSL 支持用 `-sigopt distid:...` 配置文本 ID，或用 `-sigopt hexdistid:...` 配置二进制 ID。下例使用仪器的示例文本 ID。生成的 DER 签名需要在签名端转换为原始 `r || s`。[OpenSSL dgst 文档](https://docs.openssl.org/3.5/man1/openssl-dgst/)

```sh
openssl dgst -sm3 -sign sm2.pem -sigopt distid:instrument-42 -out App.sig.der App.bin
openssl dgst -sm3 -binary -out App.sm3 App.bin
```

`gmssl_sm2_verify` 可单独验证任意消息，沿用同一套 ID、原始公钥与签名接口。独立计算 App 摘要时，可对每段 Flash 内容调用 `sm3_update`，前后分别调用 `sm3_init` 和 `sm3_finish`，输出 32 字节。固件入口直接读取连续 Flash 区间，两遍读取均使用常量大小的工作空间。

## 接入 SM4

编译 `src/sm4.c` 和 `src/sm4_ctr.c`，包含 `<gmssl/sm4.h>`。密钥和分组均为 16 字节，调用方提供密钥和工作缓冲区，算法全程使用软件实现。

| 接口 | 用法 |
| --- | --- |
| `sm4_set_encrypt_key` / `sm4_set_decrypt_key` | 将 16 字节密钥扩展为加密或解密轮密钥。 |
| `sm4_encrypt` / `sm4_encrypt_blocks` | 仅处理完整的 16 字节分组。使用正序轮密钥加密，使用逆序轮密钥解密。 |
| `sm4_cbc_encrypt_blocks` / `sm4_cbc_decrypt_blocks` | 无填充 CBC。加密每条新消息时使用调用方提供的不可预测 IV。每次调用会把最后一个密文块写回 IV，以便后续续接。 |
| `sm4_ctr_encrypt` | 支持任意长度。加解密都用正序轮密钥和相同的初始计数器。计数器按 128 位大端整数递增，尾段会消耗一个完整计数器分组。 |
| `sm4_ctr_encrypt_init/update/finish` | 接收任意长度的分片，`update` 输出完整分组，`finish` 输出尾段。输入和输出缓冲区分开，容量与返回值约定见头文件。 |

CBC 和 CTR 提供保密性，固件真实性仍由 SM2 验签确认。CTR 要求相同密钥下各条消息使用的计数区间互不重叠且不回绕。工作模式、IV 或计数器来源、密钥管理和消息格式由上层确定。现有 `gmssl_firmware_verify` 继续校验原始 App 字节。 [SM4 头文件](include/gmssl/sm4.h) [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final)

## 源码与补丁

| 文件 | 保留理由 |
| --- | --- |
| `src/sm3.c` | 上游 SM3 小体积压缩函数及流式摘要接口，供 App 摘要和 SM2 的 ZA、e 计算使用。 |
| `src/sm2_sign.c` | 抽取上游 `sm2_do_verify` 和 `sm2_compute_z` 的验签逻辑，适配设备 ID、原始签名和公钥。 |
| `src/sm2_z256.c` | 上游 SM2 通用 C 大整数、Montgomery 域和椭圆曲线运算，用于解析公钥、计算 `tP + sG` 及恢复仿射坐标。 |
| `src/sm2_z256.h` | 提供上述两个 SM2 C 文件之间使用的内部类型和函数声明。 |
| `include/gmssl/sm3.h` | 保留 `SM3_CTX`、摘要长度和流式接口。 |
| `include/gmssl/endian.h` | 保留上游大端读写和 SM3、SM4 使用的循环移位宏。 |
| `src/firmware_verify.c` | 实现先验固件摘要、再验原始 App 签名的 Bootloader 入口。 |
| `include/gmssl/cortex_m_verify.h` | 声明原始公钥、签名和设备 ID 的公开接口与参数约定。 |
| `src/sm4.c` | 抽取上游小体积实现，保留密钥扩展、分组变换、CBC 和 128 位 CTR 分组处理。 |
| `src/sm4_ctr.c` | 抽取上游 128 位 CTR 字节及流式接口，保留参数检查和返回值。 |
| `include/gmssl/sm4.h` | 声明裸机 SM4 接口、轮密钥、流式上下文和缓冲区约定。 |

`example/startup.S` 提供示例向量表、复位入口和数据段初始化，`example/stm32f4.ld` 为示例镜像划定 64 KiB Flash。`example/main.c` 从 Flash 中的公开向量执行验签，可在验签通过后执行 SM4 测试。启动代码将返回状态写到 `boot_result`，0 表示成功，1 表示验签失败，2 及以上表示 SM4 测试失败。`example/memory.c` 是本移植提供的 freestanding 运行时，仅实现 `memcpy` 和 `memset`。构建使用显式文件列表，以 `-nostdlib` 跳过默认运行库，并用 `-lgcc` 提供编译器所需的辅助例程。目标镜像无需 libc、HAL、操作系统、文件 IO、socket、动态内存和随机数。

补丁保留 `1 <= r,s < n`、`t = (r+s) mod n != 0` 和最终 `r' == r` 检查，并要求 `tP+sG` 能取得仿射坐标。公钥解析复用上游坐标范围与曲线方程检查。ZA 使用上游曲线参数，按 `ENTLA || ID || a || b || xG || yG || xA || yA` 逐段输入 SM3。流式计算直接使用公钥经检查的大端坐标。SM3 的常量表和生成元都存放在只读区。标量预计算使用实际仿射结构体传递坐标，避开两个不同结构体类型间的指针转换。

SM4 保留上游小体积路径的 32 轮变换、256 字节 S 盒及密钥扩展常量。表和常量位于只读区。S 盒输出先转为 `uint32_t` 再移位，确保最高字节置位时也按无符号运算。CBC 零分组加密保留原 IV，CTR 去掉宿主机日志。SM4 采用按输入状态查表的实现，侧信道防护和真机行为未验证。

### 去掉生成元预计算表的等价性

原版用宽度 7 的 Booth 分窗，静态表为每个窗口保存 `[j]([2^(7i)]G)`。按窗口的有符号数字累加得到 `[k]G`。移植版将该表的首项作为同一个 Montgomery 表示的 `G`，以 Montgomery 形式的 1 作为 Jacobian `Z`，调用原有 `sm2_z256_point_mul`。通用算法以宽度 5 对同一整数 `k` 分窗，从高到低每次先倍点 5 次，再加当前窗口对应的 `[d_i]G`。两种分窗都表示同一个 `k`，因此得到同一个群元素，比较结果时统一转换为仿射坐标并单独比较无穷远点状态。原版参考 ELF 的 `sm2_z256_pre_comp` 为 **151,552 B**，两个移植版 ELF 都没有该符号。

相对上游的 Git 补丁可在移植分支上生成。工作区交付的同一补丁位于 `build-cortex-m/`。

```sh
git format-patch 24ae482701a7b124826c382fffc55c19f76d475d..HEAD -o build-cortex-m
```

Apache-2.0 文本随本目录分发。移植源码保留原 GmSSL 作者版权和源文件中的 OpenSSL、Intel 版权及许可声明。见 [LICENSE](LICENSE) 和 [sm2_z256.c](src/sm2_z256.c)。

## 构建与测试

使用 Python 3.12 或更高版本，以及 PATH 上的 `arm-none-eabi-gcc`、`arm-none-eabi-size`、`arm-none-eabi-nm`、`arm-none-eabi-objcopy`。可通过 `CROSS_COMPILE` 指定工具前缀。从仓库根目录运行一条命令同时构建两档镜像。

```sh
python cortex-m/build.py
python cortex-m/build.py --with-sm4
```

构建选项为 `-mcpu=cortex-m4 -mthumb -mfloat-abi=soft`、`-ffunction-sections -fdata-sections` 和链接选项 `--gc-sections`。默认构建在 `build-cortex-m/{Os,O2}` 生成最小验签镜像。加 `--with-sm4` 还会在 `build-cortex-m/sm4/{Os,O2}` 生成同时执行 SM2、SM3 和 SM4 的 `verify-sm4` 镜像。构建产物包括 ELF、BIN、HEX、MAP、节与符号大小、GCC 栈使用报告。示例使用已提交的公开测试向量，所有镜像均以 Flash 地址 `0x08000000` 为起点。

测试需要 Git、OpenSSL 3 和 Unicorn。测试脚本初次使用时可安装固定版本的模拟器。

```sh
python -m pip install unicorn==2.1.4
python cortex-m/tests/run.py
```

若 OpenSSL 不在 PATH，使用 `--openssl` 传入其可执行文件路径。脚本在主机生成 SM2 测试密钥，以显式 `distid:1234567812345678`、另一组含二进制字节的仪器 ID 和显式空 ID 分别签名，用 OpenSSL 先验签，再将公开向量交给交叉编译的测试镜像。也可加 `--fixed` 重跑仓库中的公开向量。原版参考镜像用同一交叉工具链编译固定提交中的原始算法源文件，启用 `ENABLE_SMALL_FOOTPRINT` 并关闭日志。参考镜像使用独立的大 Flash 区域容纳原表。

SM4 测试执行标准单分组向量、多分组处理，以及与 OpenSSL 生成的 CBC 和 CTR 密文逐字节对比。覆盖原地解密、CBC 跨调用续接和空输入、CTR 128 位计数进位与 49 字节尾段、CTR 流式分片和错误参数。 [SM4 测试程序](tests/sm4_selftest.c)

## 验证结果

工具链为 **GNU Tools for STM32 14.3.rel1.20251027-0700 / arm-none-eabi-gcc 14.3.1**，签名端为 **OpenSSL 3.5.6**，运行端为 **Unicorn 2.1.4 Cortex-M4**。两档最小镜像都从复位入口运行至 `boot_result = 0`。

| 优化 | `.text`（B，含向量表） | `.rodata`（B） | `.data`（B） | `.bss`（B） | BIN（B） |
| --- | ---: | ---: | ---: | ---: | ---: |
| `-Os` | 6,648 | 1,172 | 0 | 4 | **7,820** |
| `-O2` | 9,456 | 1,172 | 0 | 4 | **10,628** |

两档组合镜像均通过 SM4 测试，链接包含 11 个公开 SM4 函数。以下数值包括 SM4 测试代码和公开向量。组合镜像的 GCC 静态栈估算和模拟器栈水位与下文最小验签镜像的对应数据一致。

| 组合镜像优化 | `.text`（B，含向量表） | `.rodata`（B） | `.data`（B） | `.bss`（B） | BIN（B） |
| --- | ---: | ---: | ---: | ---: | ---: |
| `-Os` | 8,696 | 1,812 | 0 | 4 | **10,508** |
| `-O2` | 11,732 | 1,820 | 0 | 4 | **13,556** |

每档 ELF 的 10 个最大定长符号如下，大小取自 `arm-none-eabi-nm -S --size-sort`。

| `-Os` 符号 | B | `-O2` 符号 | B |
| --- | ---: | --- | ---: |
| `sm2_z256_point_get_xy` | 748 | `sm2_z256_point_add` | 1,634 |
| `sm2_z256_point_add` | 704 | `sm2_z256_point_add_affine` | 1,196 |
| `sm2_z256_point_mul` | 664 | `sm2_z256_point_get_xy` | 944 |
| `sm2_z256_modp_mont_mul` | 536 | `sm2_z256_point_mul` | 792 |
| `sm3_compress_blocks` | 492 | `sm2_z256_point_from_bytes` | 604 |
| `sm2_z256_point_add_affine` | 440 | `sm3_compress_blocks` | 568 |
| `gmssl_sm2_verify` | 392 | `sm2_z256_modp_mont_mul` | 480 |
| `sm2_z256_point_from_bytes` | 360 | `sm2_z256_point_dbl` | 408 |
| `sm2_z256_point_dbl` | 308 | `gmssl_sm2_verify` | 396 |
| `test_app` | 257 | `test_app` | 257 |

两档优化下，移植版和原版分别通过同一组 **29 项**检查，并逐字节匹配 **69 个**生成元标量乘法输出。标量集合覆盖 `0`、`1`、`n-1`、`n`、`n+1`、分窗与 64 位字边界附近的值，以及固定种子生成的向量。

| 验证项 | 两档移植版和原版的结论 |
| --- | --- |
| 分块 SM3(`abc`) | `66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0` |
| App 分块 SM3 | 1、63、64 和 65 字节分块均与 OpenSSL 摘要一致。 |
| OpenSSL 正确签名 | 两种仪器 ID 的 App 签名均通过，显式空 ID 的空消息签名通过。 |
| App 或消息篡改 | 单字节篡改被拒绝。为篡改后的 App 重算期望摘要仍被拒绝。错误摘要及空 App 被拒绝。 |
| 签名、公钥或 ID 错误 | 篡改签名、另一把有效公钥、零点、离曲线点、越界坐标、互换仪器 ID、超长 ID 以及 NULL ID 均被拒绝。 |
| `r/s` 边界 | 分别拒绝 `r=0,n,n+1`、`s=0,n,n+1` 和 `t=0`。 |

| 优化 | GCC 静态栈估算（B） | 示例模拟器栈水位（B） | 验签入口动态指令数 |
| --- | ---: | ---: | ---: |
| `-Os` | 3,680 | 3,516 | 37,702,558 |
| `-O2` | 3,736 | 3,576 | 34,081,887 |

栈估算取 `-fstack-usage` 和 `-fcallgraph-info=su` 报告，从示例 `main` 累加最长的调用链路径。模拟器水位取预填充栈区域中最低被写入的位置，覆盖示例的实际执行路径。示例按 4 KiB 预留栈，STM32 工程还要计入外层调用与中断栈帧。

动态指令数在模拟器中从 `gmssl_firmware_verify` 入口计到返回，输入为仓库中固定的 257 B App，包含摘要比对、ZA/e 与 SM2 验签。用 `T_est = 指令数 × 平均 CPI / CPU 频率` 做耗时估算，平均 CPI 取决于指令、流水线、Flash 等待周期及缓存配置。STM32F4 真机启动、栈水位和验签耗时均**未验证**。板端可在实际运行时钟和 Flash 设置下，用 DWT `CYCCNT` 测量入口到返回的周期差。

## 集成边界

示例关闭中断，以 RAM 中的结果供调试器检查。正式 Bootloader 应由自身启动代码初始化板卡，在可信区域保存每台仪器的 ID 和公钥，管理 App 地址范围、更新状态、版本回滚策略及跳转。当前验签按原始 App 字节设计，签名中需要认证的版本或元数据应由固件格式明确纳入签名消息。
